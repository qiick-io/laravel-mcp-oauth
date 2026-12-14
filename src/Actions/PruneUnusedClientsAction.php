<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Support\Facades\Date;
use Laravel\Passport\Passport;
use LogicException;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\UnusedClientsPruneData;
use Qiick\McpOAuth\Events\McpUnusedClientsPrunedEvent;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use Qiick\McpOAuth\Internal\SubjectStores;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Throwable;

/**
 * Deletes dynamically registered DCR and CIMD clients older than `unused_client_retention_hours`
 * (24) ago that no user ever authorised, in chunks. A
 * client counts as authorised when its metadata row has
 * `first_authorized_at`, which the retention purge never clears, or when the
 * product still lists a grant for it (GrantStoreContract::everAuthorized(), a revoked
 * one included): a grant alone would be forgotten once purged. A client in
 * retention (`revoked_at` set) is left to `mcp-oauth:prune-revoked`, and a
 * product's own Passport client (no metadata row) is never touched.
 *
 * It also cleans up after clients deleted outside the package: their metadata
 * rows ({@see OAuthClientMetadata::orphaned()}), the cascade a foreign key
 * cannot provide here; every Passport code and access token whose client row
 * is gone, registered or not, which export and erasure attribute to no one;
 * and refresh tokens whose access token is gone.
 *
 * @internal
 */
final class PruneUnusedClientsAction
{
    public function __construct(
        private readonly GrantStoreContract $grantStore,
        private readonly DeleteClientAction $deleteClient,
        private readonly ConfigRepository $config,
        private readonly Dispatcher $events,
    ) {}

    /**
     * @throws LogicException if Passport's models and the metadata do not share a connection
     */
    public function execute(bool $isDryRun): UnusedClientsPruneData
    {
        self::assertOneConnection();

        $retentionHours = BoundedPositiveInt::require(
            $this->config->get('mcp-oauth.unused_client_retention_hours'),
            'unused_client_retention_hours',
            BoundedPositiveInt::UNUSED_CLIENT_RETENTION_HOURS_MAX,
        );
        $cutoff = CarbonImmutable::instance(Date::now('UTC'))->subHours($retentionHours);
        $unusedClientIds = [];

        // A page of rows at a time, so a large backlog never holds every client in memory.
        $rowsPerChunk = 100;

        OAuthClientMetadata::query()
            ->whereIn('registration_source', ['dcr', 'cimd'])
            ->whereNull('revoked_at')
            ->whereNull('first_authorized_at')
            ->chunkById($rowsPerChunk, function ($metadataRows) use ($cutoff, &$unusedClientIds): void {
                /** @var list<string> $clientIds client ids are UUID strings */
                $clientIds = $metadataRows->pluck('client_id')->all();
                /** @var list<string> $oldClientIds */
                $oldClientIds = Passport::client()->newQuery()
                    ->whereKey($clientIds)
                    ->where('created_at', '<', $cutoff->setTimezone(date_default_timezone_get()))
                    ->pluck('id')
                    ->all();

                array_push($unusedClientIds, ...array_diff($oldClientIds, $this->grantStore->everAuthorized($oldClientIds)));
            });

        if ($isDryRun) {
            return new UnusedClientsPruneData(
                count($unusedClientIds),
                $cutoff->toDateTimeImmutable(),
                OAuthClientMetadata::orphaned()->count(),
                array_sum(array_map(static fn (QueryBuilder $credentials): int => $credentials->count(), self::clientlessCredentials())),
                self::detachedRefreshTokens(afterClientlessCleanup: true)->count(),
            );
        }

        $prunedClientCount = 0;

        foreach ($unusedClientIds as $clientId) {
            $prunedClientCount += $this->deleteIfStillUnused($clientId) ? 1 : 0;
        }

        $orphanedMetadataCount = 0;

        // By metadata id, so rows deleted along the way never shift a page.
        OAuthClientMetadata::orphaned()->select(['id', 'client_id'])->chunkById($rowsPerChunk, function ($orphanedRows) use (&$orphanedMetadataCount): void {
            /** @var list<string> $orphanedClientIds client ids are UUID strings */
            $orphanedClientIds = $orphanedRows->pluck('client_id')->all();

            foreach ($orphanedClientIds as $clientId) {
                $orphanedMetadataCount += $this->deleteOrphan($clientId);
            }
        });

        $this->events->dispatch(new McpUnusedClientsPrunedEvent($prunedClientCount, $cutoff->toDateTimeImmutable()));

        // Then every code and access token whose client is gone, registered or
        // not: export and erasure attribute them to no one. Their refresh tokens
        // are left detached, and go with the last statement.
        $clientlessCredentialCount = array_sum(array_map(static fn (QueryBuilder $credentials): int => $credentials->delete(), self::clientlessCredentials()));
        $detachedRefreshTokenCount = self::detachedRefreshTokens()->delete();

        return new UnusedClientsPruneData($prunedClientCount, $cutoff->toDateTimeImmutable(), $orphanedMetadataCount, $clientlessCredentialCount, $detachedRefreshTokenCount);
    }

    /**
     * Deletes the metadata of a client that is gone, and never the client row,
     * in one transaction. The DELETE runs only while no `oauth_clients` row has
     * the id, checked in that same statement. On PostgreSQL at READ COMMITTED a
     * DELETE that waited for a row lock still works from its older snapshot,
     * so a client restored under its old id while it waited would lose its
     * metadata: a last, locking read in a new statement sees such a restore,
     * and the transaction is rolled back. A restore that commits after that
     * read loses the metadata all the same; export and erasure do not depend
     * on it.
     *
     * @return int how many metadata rows went: 0 or 1
     */
    private function deleteOrphan(string $clientId): int
    {
        $connection = (new OAuthClientMetadata)->getConnection();
        $client = Passport::client();

        $connection->beginTransaction();

        try {
            $deletedMetadataCount = $connection->table((new OAuthClientMetadata)->getTable())->where('client_id', $clientId)->whereNotExists(
                static fn (QueryBuilder $clientRows): QueryBuilder => $clientRows->from($client->getTable())->where($client->getKeyName(), $clientId),
            )->delete();
            $isClientRestored = $connection->table($client->getTable())->where($client->getKeyName(), $clientId)->sharedLock()->exists();
        } catch (Throwable $exception) {
            $connection->rollBack();

            throw $exception;
        }

        if ($isClientRestored) {
            $connection->rollBack();

            return 0;
        }

        try {
            $connection->commit();
        } catch (Throwable $exception) {
            // A failed COMMIT (SQLite checks deferred foreign keys there) leaves
            // the transaction open: close it, so the connection's next caller,
            // such as the next request of a long-lived worker, starts clean.
            $connection->rollBack();

            throw $exception;
        }

        return $deletedMetadataCount;
    }

    /**
     * Passport's codes and access tokens whose client row is gone, on the
     * physical tables, each one statement whatever their number.
     *
     * @return list<QueryBuilder>
     */
    private static function clientlessCredentials(): array
    {
        $connection = (new OAuthClientMetadata)->getConnection();
        $client = Passport::client();
        $clientIds = $connection->table($client->getTable())->select($client->getKeyName());

        return array_map(
            static fn (string $table): QueryBuilder => $connection->table($table)->whereNotIn('client_id', clone $clientIds),
            [Passport::token()->getTable(), Passport::authCode()->getTable()],
        );
    }

    /**
     * Refresh tokens whose access token is gone, as Passport's own purge leaves
     * them: they name no user, so neither export nor erasure can reach them.
     */
    private static function detachedRefreshTokens(bool $afterClientlessCleanup = false): QueryBuilder
    {
        $connection = (new OAuthClientMetadata)->getConnection();
        $client = Passport::client();
        $remainingAccessTokenIds = $connection->table(Passport::token()->getTable())->select('id');

        if ($afterClientlessCleanup) {
            // The dry run counts what the real run will find: the access tokens
            // of clients that are gone will be deleted first.
            $remainingAccessTokenIds->whereIn('client_id', $connection->table($client->getTable())->select($client->getKeyName()));
        }

        return $connection->table(Passport::refreshToken()->getTable())
            ->whereNotIn(SubjectStores::exactAccessTokenId($connection), $remainingAccessTokenIds);
    }

    /**
     * The orphan sweep deletes on the metadata connection by table name, so
     * every Passport model must live there too: on another connection the
     * same-named table of the wrong database would be cleaned (the export and
     * erasure selector has the same rule).
     *
     * @throws LogicException
     */
    private static function assertOneConnection(): void
    {
        $connection = OAuthClientMetadata::query()->getConnection();

        foreach ([Passport::client(), Passport::token(), Passport::refreshToken(), Passport::authCode()] as $passportModel) {
            if ($passportModel->getConnection() !== $connection) {
                throw new LogicException('MCP OAuth client pruning requires Passport and its client metadata to share a database connection.');
            }
        }
    }

    /**
     * The selection above may be minutes old: a user may have approved the
     * client since, or an admin blocked it. Re-read under a
     * row lock, in the transaction that deletes, so an approval committed
     * first keeps the client, and one that comes later waits for the delete.
     */
    private function deleteIfStillUnused(string $clientId): bool
    {
        /** @var bool $isDeleted Laravel 12 types transaction() as mixed */
        $isDeleted = OAuthClientMetadata::query()->getConnection()->transaction(function () use ($clientId): bool {
            $metadata = OAuthClientMetadata::lockForGrantWrite($clientId);
            $isStillUnused = $metadata !== null
                && $metadata->getAttribute('first_authorized_at') === null
                && $metadata->getAttribute('revoked_at') === null;

            if ($isStillUnused) {
                $this->deleteClient->execute($clientId);
            }

            return $isStillUnused;
        });

        return $isDeleted;
    }
}
