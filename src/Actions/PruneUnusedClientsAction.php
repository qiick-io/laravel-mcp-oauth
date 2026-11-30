<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Support\Facades\Date;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\UnusedClientsPruneData;
use Qiick\McpOAuth\Events\McpUnusedClientsPrunedEvent;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use Qiick\McpOAuth\Models\OAuthClientMetadata;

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

    public function execute(bool $isDryRun): UnusedClientsPruneData
    {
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
            return new UnusedClientsPruneData(count($unusedClientIds), $cutoff->toDateTimeImmutable(), OAuthClientMetadata::orphaned()->count());
        }

        $prunedClientCount = 0;

        foreach ($unusedClientIds as $clientId) {
            $prunedClientCount += $this->deleteIfStillUnused($clientId) ? 1 : 0;
        }

        $orphanedMetadataCount = 0;

        /** @var list<string> $orphanedClientIds client ids are UUID strings */
        $orphanedClientIds = OAuthClientMetadata::orphaned()->pluck('client_id')->all();

        foreach ($orphanedClientIds as $clientId) {
            $orphanedMetadataCount += $this->deleteIfStillOrphaned($clientId) ? 1 : 0;
        }
        $this->events->dispatch(new McpUnusedClientsPrunedEvent($prunedClientCount, $cutoff->toDateTimeImmutable()));

        return new UnusedClientsPruneData($prunedClientCount, $cutoff->toDateTimeImmutable(), $orphanedMetadataCount);
    }

    /**
     * A product may restore a client under its old id between the selection
     * and here. Lock the metadata row first (waiting for a restore that holds
     * it), then check the client in a new, locking read, which sees a restore
     * committed meanwhile. The client's Passport credentials go with the
     * metadata: without it they would no longer count as the package's, and
     * export and erasure would miss them.
     */
    private function deleteIfStillOrphaned(string $clientId): bool
    {
        /** @var bool $isDeleted Laravel 12 types transaction() as mixed */
        $isDeleted = OAuthClientMetadata::query()->getConnection()->transaction(function () use ($clientId): bool {
            $hasMetadata = OAuthClientMetadata::query()->where('client_id', $clientId)->lockForUpdate()->exists();
            $isStillOrphaned = $hasMetadata && ! OAuthClientMetadata::hasPassportClientRow($clientId);

            if ($isStillOrphaned) {
                $this->deleteClient->execute($clientId);
            }

            return $isStillOrphaned;
        });

        return $isDeleted;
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
