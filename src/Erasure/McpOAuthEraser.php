<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Erasure;

use Closure;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use InvalidArgumentException;
use LogicException;
use PDOException;
use Qiick\McpOAuth\Events\SubjectErasedEvent;
use Qiick\McpOAuth\Exceptions\AmbiguousSubjectAttributionException;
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
 * after commit, registered by the package or not. Only
 * the person's own rows are ever locked. It refuses before touching anything when the Passport
 * setup does not tie a user key to one person (SubjectAttribution). A
 * credential whose client row is gone, or a refresh token whose access token
 * is, names no one and is left to `mcp-oauth:prune-unused-clients`: deleting
 * the whole instance's here held other users' refreshes until the commit.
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

        $stores = [];

        try {
            // The attribution check and every statement after it share one
            // transaction on the primary.
            $connection->transaction(function () use ($connection, $userId, $publicIds, $mode, $organisationId, $dryRun, &$stores): void {
                $subjectStores = SubjectStores::of($userId, $publicIds, 'erasure', $organisationId === null ? null : strtolower($organisationId));
                $isOrganisationScoped = $organisationId !== null;
                $stores = $this->eraseStores($subjectStores, $isOrganisationScoped, $dryRun);
                // Pending consent and its cancellation version belong to the account, so an
                // organisation-scoped run leaves both cache keys alone.
                $pendingKey = PendingAuthorizationRequestService::pendingKey($userId);
                $lifecycleKey = PendingAuthorizationRequestService::lifecycleKey($userId);
                $pendingCount = (int) $this->cache->has($pendingKey) + (int) $this->cache->has($lifecycleKey);
                $isPendingErased = ! $isOrganisationScoped;
                $stores['cache:pending-authorization'] = $isPendingErased
                    ? self::counts(deleted: $pendingCount)
                    : ['deleted' => 0, 'anonymised' => 0, 'kept' => $pendingCount, 'reason' => 'outside_organisation_scope'];

                if (! $dryRun) {
                    if ($isPendingErased) {
                        // Under the user's lock, so a page update already in flight cannot write it back.
                        $connection->afterCommit(fn () => $this->pendingRequests->forgetFor($userId));
                    }

                    // The event reports both passes. Under a caller's transaction these run at its
                    // commit, after erase() has returned the first pass.
                    $connection->afterCommit(function () use ($subjectStores, $isOrganisationScoped, &$stores): void {
                        $stores = self::withStragglers($stores, $this->eraseStragglers($subjectStores, $isOrganisationScoped));
                    });
                    $connection->afterCommit(function () use ($mode, $dryRun, &$stores): void {
                        $this->events->dispatch(new SubjectErasedEvent(new ErasureReport('qiick/laravel-mcp-oauth', $mode, $dryRun, $stores)));
                    });
                }
            });
        } catch (PDOException) {
            // QueryException and DeadlockException (inside a caller transaction) repeat the bound subject values.
            throw new RuntimeException('MCP OAuth erasure could not access its data stores.');
        }

        return new ErasureReport('qiick/laravel-mcp-oauth', $mode, $dryRun, $stores);
    }

    /**
     * Adds the rows the straggler pass wrote to the first pass's counts.
     *
     * @param  array<string, array{deleted: int, anonymised: int, kept: int, reason: ?string}>  $stores
     * @param  array<string, array{deleted: int, anonymised: int, kept: int, reason: ?string}>  $stragglers
     * @return array<string, array{deleted: int, anonymised: int, kept: int, reason: ?string}>
     */
    private static function withStragglers(array $stores, array $stragglers): array
    {
        foreach ($stragglers as $store => $counts) {
            $stores[$store] = self::counts(
                deleted: $stores[$store]['deleted'] + $counts['deleted'],
                anonymised: $stores[$store]['anonymised'] + $counts['anonymised'],
                kept: $stores[$store]['kept'] + $counts['kept'],
            );
        }

        return $stores;
    }

    /** @return array<string, array{deleted: int, anonymised: int, kept: int, reason: ?string}> */
    private function eraseStores(SubjectStores $subjectStores, bool $isOrganisationScoped, bool $dryRun): array
    {
        // Delete credentials and replay keys in dependency order. They have no anonymous form.
        $subjectCredentials = $subjectStores->credentials;
        ['bindings' => $bindingsTable, 'exchanges' => $exchangesTable, 'auth_codes' => $authCodesTable] = $subjectStores->tables;
        $lock = static fn (Builder $row): int => (int) ($row->lockForUpdate()->first() !== null);

        if (! $dryRun) {
            // Refresh reuse locks bindings before Passport credentials.
            // Keep the locked rows until scoped token attribution is finished.
            self::writeEachRow($subjectCredentials[$bindingsTable], 'grant_id', $lock);
        }

        $stores = [];

        foreach ($subjectCredentials as $table => $query) {
            if (! $dryRun && ! $isOrganisationScoped && $table === $exchangesTable) {
                // Exchange locks the code before it writes its evidence.
                self::writeEachRow($subjectCredentials[$authCodesTable], 'id', $lock);
            }

            $stores[$table] = self::counts(deleted: $dryRun
                ? $query->count()
                : self::writeEachRow($query, $subjectStores->keyOf($table), static fn (Builder $row): int => $row->delete()));
        }

        $stores[$subjectStores->blockedHostsTable] = self::counts(anonymised: $dryRun
            ? $subjectStores->blockedHosts->count()
            : self::writeEachRow($subjectStores->blockedHosts, 'id', static fn (Builder $row): int => $row->update([
                'created_by' => null,
                'reason' => null,
                'metadata' => null,
            ])));
        $scrubbedConsent = $this->scrubConsent($subjectStores->consentRecords, $dryRun);
        $stores[$subjectStores->consentRecordsTable] = self::counts(anonymised: $scrubbedConsent, kept: $scrubbedConsent);

        return $stores;
    }

    /**
     * Under MySQL's REPEATABLE READ the erasure read its rows as of the first
     * read of its transaction, or of the caller's. A refresh that committed
     * between that read and the binding lock left tokens it could not see.
     *
     * @return array<string, array{deleted: int, anonymised: int, kept: int, reason: ?string}>
     */
    private function eraseStragglers(SubjectStores $subjectStores, bool $isOrganisationScoped): array
    {
        try {
            return $subjectStores->connection->transaction(fn (): array => $this->eraseStores($subjectStores, $isOrganisationScoped, dryRun: false));
        } catch (PDOException) {
            // As in erase(): the message carries subject values, and the caller's commit would rethrow it.
            throw new RuntimeException('MCP OAuth erasure could not access its data stores.');
        }
    }

    /**
     * Reads the rows' primary keys once without a lock, then writes them one by
     * one by primary key. InnoDB locks every row and gap a write scans, also of
     * other users, until the commit, and scans a small table even for a list of
     * primary keys. The keys are one snapshot: a refresh token attributed through
     * its access token stays attributed when that access token goes meanwhile.
     *
     * shortcut: the keys are read whole, in one statement, for that snapshot (each
     * write is one row); page the read if one person's rows ever outgrow one result set.
     *
     * @param  Closure(Builder): int  $write
     * @return int how many rows were written
     */
    private static function writeEachRow(Builder $rows, string $key, Closure $write): int
    {
        $writtenCount = 0;

        foreach ((clone $rows)->orderBy($key)->pluck($key) as $identifier) {
            $writtenCount += $write($rows->newQuery()->from($rows->from)->where($key, $identifier));
        }

        return $writtenCount;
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
        $retentionUntil = Date::now('UTC')->addDays($retentionDays);

        return self::writeEachRow($consent, 'id', static function (Builder $record) use ($retentionUntil): int {
            (clone $record)->whereNull('retention_until')->update(['retention_until' => $retentionUntil]);

            return $record->update([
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
        });
    }

    /** @return array{deleted: int, anonymised: int, kept: int, reason: ?string} */
    private static function counts(int $deleted = 0, int $anonymised = 0, int $kept = 0): array
    {
        return ['deleted' => $deleted, 'anonymised' => $anonymised, 'kept' => $kept, 'reason' => $kept > 0 ? 'consent_evidence' : null];
    }
}
