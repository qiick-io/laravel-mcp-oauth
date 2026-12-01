<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Erasure;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use InvalidArgumentException;
use LogicException;
use Qiick\McpOAuth\Events\SubjectErasedEvent;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use Qiick\McpOAuth\Internal\SubjectStores;
use RuntimeException;
use SensitiveParameter;

/**
 * Erases subject data the package owns while preserving consent evidence and
 * keeping a host block in force after its author has been unlinked.
 *
 * It deletes all of the person's Passport codes, access tokens and refresh
 * tokens of clients of their user provider, registered or not: a client whose metadata row was lost cannot be
 * told apart from the product's own, and no personal data may stay behind.
 * Those of clients without metadata are reported apart, as
 * `unclassified:<table>` stores.
 *
 * @api
 */
final class McpOAuthEraser
{
    public const string DELETE = 'delete';

    public const string ANONYMISE = 'anonymise';

    public function __construct(private readonly ConfigRepository $config, private readonly Dispatcher $events) {}

    /**
     * The product locks out the subject and revokes its grants before invoking
     * the package eraser. A real run dispatches SubjectErasedEvent after commit.
     *
     * @param  list<string>  $publicIds
     * @param  list<string>  $identifiers
     *
     * @throws InvalidArgumentException if the input fails validation
     * @throws OrganisationScopeUnsupportedException if an organisation is supplied
     * @throws LogicException if the stores cannot share a transaction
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

        if ($organisationId !== null) {
            throw new OrganisationScopeUnsupportedException;
        }

        $subjectStores = SubjectStores::of($userId, $publicIds, 'erasure');
        $connection = $subjectStores->connection;
        // Delete credentials and replay keys in dependency order. They have no anonymous form.
        $subjectCredentials = $subjectStores->credentials;
        $subjectBlocks = $subjectStores->blockedHosts;
        $subjectConsent = $subjectStores->consentRecords;

        try {
            return $connection->transaction(function () use ($connection, $mode, $dryRun, $subjectStores, $subjectConsent, $subjectBlocks, $subjectCredentials): ErasureReport {
                $stores = [];
                $refreshTable = $subjectStores->tables['refresh_tokens'];
                // Housekeeping: refresh tokens Passport's purge detached from their
                // access token name no user, so no erasure could ever reach them.
                $stores["detached:{$refreshTable}"] = self::counts(deleted: self::deleteOrCount($subjectStores->detachedRefreshTokens, $dryRun));

                foreach ($subjectCredentials as $table => $query) {
                    $classes = $subjectStores->credentialClasses[$table] ?? null;

                    if ($classes === null) {
                        $stores[$table] = self::counts(deleted: self::deleteOrCount($query, $dryRun));

                        continue;
                    }

                    // Each class is deleted with its own condition in the statement,
                    // so a count is always what that statement removed.
                    $stores[$table] = self::counts(deleted: self::deleteOrCount($classes['registered'], $dryRun));
                    $stores["unclassified:{$table}"] = self::counts(deleted: self::deleteOrCount($classes['unclassified'], $dryRun));
                }

                $stores[$subjectStores->blockedHostsTable] = self::counts(anonymised: $dryRun ? $subjectBlocks->count() : $subjectBlocks->update([
                    'created_by' => null,
                    'reason' => null,
                    'metadata' => null,
                ]));
                $scrubbedConsent = $this->scrubConsent($subjectConsent, $dryRun);
                $stores[$subjectStores->consentRecordsTable] = self::counts(anonymised: $scrubbedConsent, kept: $scrubbedConsent);
                $report = new ErasureReport('qiick/laravel-mcp-oauth', $mode, $dryRun, $stores);

                if (! $dryRun) {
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
        (clone $consent)->whereNull('retention_until')->update(['retention_until' => Date::now()->addDays($retentionDays)]);

        return $consent->update([
            'user_identifier' => null,
            'grant_id' => null,
            'redirect_uri' => null,
            'redirect_host' => null,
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
