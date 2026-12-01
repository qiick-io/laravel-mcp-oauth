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
 * (24) ago that no user ever authorised, in chunks (S31). A
 * client counts as authorised when its metadata row has
 * `first_authorized_at`, which the retention purge never clears, or when the
 * product still lists a grant for it (GrantStoreContract::everAuthorized(), a revoked
 * one included): a grant alone would be forgotten once purged. A client in
 * retention (`revoked_at` set) is left to `mcp-oauth:prune-revoked`, and a
 * product's own Passport client (no metadata row) is never touched.
 *
 * It also deletes metadata rows whose Passport client is gone (deleted outside
 * the package): the cascade a foreign key cannot provide here
 * ({@see OAuthClientMetadata::orphaned()}).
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
        $cutoff = CarbonImmutable::instance(Date::now())->subHours($retentionHours);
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
                    ->where('created_at', '<', $cutoff)
                    ->pluck('id')
                    ->all();

                array_push($unusedClientIds, ...array_diff($oldClientIds, $this->grantStore->everAuthorized($oldClientIds)));
            });

        if ($isDryRun) {
            return new UnusedClientsPruneData(count($unusedClientIds), $cutoff->toDateTimeImmutable(), OAuthClientMetadata::orphaned()->count(), self::detachedRefreshTokens()->count());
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

        // After the orphans: their refresh tokens are gone, not left detached.
        $detachedRefreshTokenCount = self::detachedRefreshTokens()->delete();

        return new UnusedClientsPruneData($prunedClientCount, $cutoff->toDateTimeImmutable(), $orphanedMetadataCount, $detachedRefreshTokenCount);
    }

    /**
     * Deletes the access tokens and codes of a client that is gone (its refresh
     * tokens are then detached, and the detached sweep takes them), then its
     * metadata, and never the client row, in one transaction. Every statement
     * deletes only while no `oauth_clients` row has the id, checked in that
     * same statement. On PostgreSQL at READ COMMITTED a DELETE that waited for
     * a row lock still works from its older snapshot, so a client restored
     * under its old id while it waited would lose its metadata: a last,
     * locking read in a new statement sees such a restore, and the whole
     * transaction is rolled back. Credentials go first and the metadata last,
     * so an interrupted run is finished by the next one. The tables are
     * Passport's physical ones, past any global scope on its models, as in
     * export and erasure; subqueries keep each statement to two bound values,
     * however many tokens the client had.
     *
     * @return int how many metadata rows went: 0 or 1
     */
    private function deleteOrphan(string $clientId): int
    {
        $connection = (new OAuthClientMetadata)->getConnection();
        $client = Passport::client();
        $accessTokens = Passport::token()->getTable();
        $isClientGone = static fn (QueryBuilder $query): QueryBuilder => $query->whereNotExists(
            static fn (QueryBuilder $clientRows): QueryBuilder => $clientRows->from($client->getTable())->where($client->getKeyName(), $clientId),
        );

        $connection->beginTransaction();

        try {
            // Its refresh tokens are left detached and go with the detached sweep below.
            foreach ([$accessTokens, Passport::authCode()->getTable()] as $credentialTable) {
                $connection->table($credentialTable)->where('client_id', $clientId)->where($isClientGone)->delete();
            }

            $deletedMetadataCount = $connection->table((new OAuthClientMetadata)->getTable())->where('client_id', $clientId)->where($isClientGone)->delete();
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
     * Refresh tokens whose access token is gone, as Passport's own purge leaves
     * them: they name no user, so neither export nor erasure can reach them.
     */
    private static function detachedRefreshTokens(): QueryBuilder
    {
        $connection = (new OAuthClientMetadata)->getConnection();

        return $connection->table(Passport::refreshToken()->getTable())
            ->whereNotIn(SubjectStores::exactAccessTokenId($connection), $connection->table(Passport::token()->getTable())->select('id'));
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
     * client since (#31 review M1), or an admin blocked it. Re-read under a
     * row lock, in the transaction that deletes, so an approval committed
     * first keeps the client, and one that comes later waits for the delete.
     */
    private function deleteIfStillUnused(string $clientId): bool
    {
        /** @var bool $isDeleted Laravel 12 types transaction() as mixed */
        $isDeleted = OAuthClientMetadata::query()->getConnection()->transaction(function () use ($clientId): bool {
            $isStillUnused = OAuthClientMetadata::query()
                ->where('client_id', $clientId)
                ->whereNull('first_authorized_at')
                ->whereNull('revoked_at')
                ->lockForUpdate()
                ->exists();

            if ($isStillUnused) {
                $this->deleteClient->execute($clientId);
            }

            return $isStillUnused;
        });

        return $isDeleted;
    }
}
