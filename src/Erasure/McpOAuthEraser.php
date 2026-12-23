<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Erasure;

use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use InvalidArgumentException;
use LogicException;
use Qiick\McpOAuth\Events\SubjectErasedEvent;
use Qiick\McpOAuth\Exceptions\AmbiguousSubjectAttributionException;
use Qiick\McpOAuth\Internal\BatchedDelete;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use Qiick\McpOAuth\Internal\SubjectStores;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\PendingAuthorizationRequestService;
use RuntimeException;
use SensitiveParameter;

/**
 * Erases subject data the package owns while preserving consent evidence and
 * keeping a host block in force after its author has been unlinked.
 *
 * It deletes all of the person's Passport codes, access tokens and refresh
 * tokens of existing clients, forgets their cached pending consent request
 * after commit, registered by the package or not, one
 * statement per table. Refresh tokens that name no one go in batches. It refuses before touching anything when the Passport
 * setup does not tie a user key to one person (SubjectAttribution). A
 * credential whose client row is gone names no one and is left to
 * `mcp-oauth:prune-unused-clients`.
 *
 * @api
 */
final class McpOAuthEraser
{
    public const string DELETE = 'delete';

    public const string ANONYMISE = 'anonymise';

    public function __construct(private readonly ConfigRepository $config, private readonly Dispatcher $events, private readonly CacheRepository $cache, private readonly PendingAuthorizationRequestService $pendingRequests) {}

    /**
     * The product locks out the subject and revokes its grants before invoking
     * the package eraser. A real run dispatches SubjectErasedEvent after commit.
     *
     * @param  list<string>  $publicIds
     * @param  list<string>  $identifiers
     *
     * @throws InvalidArgumentException if the input fails validation
     * @throws LogicException if the stores cannot share a transaction
     * @throws AmbiguousSubjectAttributionException if a user key may name more than one person
     */
    public function erase(
        #[SensitiveParameter] string $userId,
        #[SensitiveParameter] string $userPublicId,
        #[SensitiveParameter] string $mode,
        #[SensitiveParameter] array $publicIds = [],
        #[SensitiveParameter] array $identifiers = [],
        #[SensitiveParameter] ?string $organisationId = null,
        bool $dryRun = false,
    ): ErasureReport {
        $this->validate($userPublicId, $mode, $publicIds, $identifiers);

        if ($organisationId !== null && ! Str::isUuid($organisationId)) {
            throw new InvalidArgumentException('Invalid MCP OAuth erasure organisation identifier.');
        }

        $connection = (new OAuthConsentRecord)->getConnection();

        try {
            // The attribution check and every statement after it share one
            // transaction on the primary.
            return $connection->transaction(function () use ($connection, $userId, $publicIds, $mode, $organisationId, $dryRun): ErasureReport {
                $subjectStores = SubjectStores::of($userId, $publicIds, 'erasure', $organisationId === null ? null : strtolower($organisationId));
                // Delete credentials and replay keys in dependency order. They have no anonymous form.
                $subjectCredentials = $subjectStores->credentials;
                $subjectBlocks = $subjectStores->blockedHosts;
                $subjectConsent = $subjectStores->consentRecords;

                if (! $dryRun) {
                    // Refresh reuse locks bindings before Passport credentials.
                    // Keep the locked rows until scoped token attribution is finished.
                    (clone $subjectCredentials[$subjectStores->tables['bindings']])
                        ->orderBy('grant_id')->lockForUpdate()->get(['grant_id']);
                }

                $stores = [];
                $refreshTable = $subjectStores->tables['refresh_tokens'];
                // Housekeeping: refresh tokens Passport's purge detached from their
                // access token name no user, so no erasure could ever reach them.
                $stores["detached:{$refreshTable}"] = self::counts(deleted: $dryRun
                    ? $subjectStores->detachedRefreshTokens->count()
                    : BatchedDelete::execute($subjectStores->detachedRefreshTokens, 'access_token_id'));

                foreach ($subjectCredentials as $table => $query) {
                    if (! $dryRun && $organisationId === null && $table === $subjectStores->tables['exchanges']) {
                        // Exchange locks the code before it writes its evidence.
                        (clone $subjectCredentials[$subjectStores->tables['auth_codes']])
                            ->orderBy('id')->lockForUpdate()->get(['id']);
                    }

                    $stores[$table] = self::counts(deleted: self::deleteOrCount($query, $dryRun));
                }

                $stores[$subjectStores->blockedHostsTable] = self::counts(anonymised: $dryRun ? $subjectBlocks->count() : $subjectBlocks->update([
                    'created_by' => null,
                    'reason' => null,
                    'metadata' => null,
                ]));
                $scrubbedConsent = $this->scrubConsent($subjectConsent, $dryRun);
                $stores[$subjectStores->consentRecordsTable] = self::counts(anonymised: $scrubbedConsent, kept: $scrubbedConsent);
                // Pending consent and its cancellation version belong to the account, so an
                // organisation-scoped run leaves both cache keys alone.
                $pendingKey = PendingAuthorizationRequestService::pendingKey($userId);
                $lifecycleKey = PendingAuthorizationRequestService::lifecycleKey($userId);
                $pendingCount = (int) $this->cache->has($pendingKey) + (int) $this->cache->has($lifecycleKey);
                $isPendingErased = $organisationId === null;
                $stores['cache:pending-authorization'] = $isPendingErased
                    ? self::counts(deleted: $pendingCount)
                    : ['deleted' => 0, 'anonymised' => 0, 'kept' => $pendingCount, 'reason' => 'outside_organisation_scope'];
                $report = new ErasureReport('qiick/laravel-mcp-oauth', $mode, $dryRun, $stores);

                if (! $dryRun) {
                    if ($isPendingErased) {
                        // Under the user's lock, so a page update already in flight cannot write it back.
                        $connection->afterCommit(fn () => $this->pendingRequests->forgetFor($userId));
                    }

                    $connection->afterCommit(fn () => $this->events->dispatch(new SubjectErasedEvent($report)));
                }

                return $report;
            });
        } catch (QueryException) {
            // The framework includes bound subject values in QueryException messages.
            throw new RuntimeException('MCP OAuth erasure could not access its data stores.');
        }
    }

    /**
     * @param  array<array-key, mixed>  $publicIds
     * @param  array<array-key, mixed>  $identifiers
     */
    private function validate(#[SensitiveParameter] string $userPublicId, #[SensitiveParameter] string $mode, #[SensitiveParameter] array $publicIds, #[SensitiveParameter] array $identifiers): void
    {
        if (! in_array($mode, [self::DELETE, self::ANONYMISE], true) || ! Str::isUuid($userPublicId)) {
            throw new InvalidArgumentException('Invalid MCP OAuth erasure mode or user public identifier.');
        }

        foreach ($publicIds as $publicId) {
            if (! is_string($publicId) || ! Str::isUuid($publicId)) {
                throw new InvalidArgumentException('Invalid MCP OAuth erasure public identifier.');
            }
        }

        foreach ($identifiers as $identifier) {
            if (! is_string($identifier) || trim($identifier) === '') {
                throw new InvalidArgumentException('Invalid MCP OAuth erasure identifier.');
            }
        }
    }

    /** Preserve the existing deadline, or start it when erasure unlinks an active grant. */
    private function scrubConsent(#[SensitiveParameter] Builder $consent, bool $dryRun): int
    {
        if ($dryRun) {
            return $consent->count();
        }

        $retentionDays = BoundedPositiveInt::require(
            $this->config->get('mcp-oauth.revoked_retention_days'),
            'revoked_retention_days',
            BoundedPositiveInt::REVOKED_RETENTION_DAYS_MAX,
        );
        (clone $consent)->whereNull('retention_until')->update(['retention_until' => Date::now('UTC')->addDays($retentionDays)]);

        return $consent->update([
            'user_identifier' => null,
            'grant_id' => null,
            'principal_id' => null,
            'redirect_uri' => null,
            'redirect_host' => null,
            // A DCR client name can carry a person's name ("Ana's laptop").
            'client_name' => null,
            'metadata_document_host' => null,
            'resource' => null,
            'resource_scopes' => null,
            'requested_scopes' => '[]',
            'granted_scopes' => null,
            'role' => null,
            'resources' => null,
            'all_resources' => false,
            'attributes' => null,
            'consent_version' => null,
            'locale' => null,
            'ip_address' => null,
            'user_agent' => null,
            'correlation_id' => null,
            'metadata' => null,
        ]);
    }

    private static function deleteOrCount(Builder $query, bool $dryRun): int
    {
        return $dryRun ? $query->count() : $query->delete();
    }

    /** @return array{deleted: int, anonymised: int, kept: int, reason: ?string} */
    private static function counts(int $deleted = 0, int $anonymised = 0, int $kept = 0): array
    {
        return ['deleted' => $deleted, 'anonymised' => $anonymised, 'kept' => $kept, 'reason' => $kept > 0 ? 'consent_evidence' : null];
    }
}
