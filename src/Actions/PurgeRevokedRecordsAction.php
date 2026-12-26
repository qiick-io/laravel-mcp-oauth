<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Eloquent\Builder as EloquentBuilder;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\Date;
use Qiick\McpOAuth\Contracts\BatchGrantLookupContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Contracts\RevokedGrantHistoryContract;
use Qiick\McpOAuth\Data\GrantBindingData;
use Qiick\McpOAuth\Data\RevokedRecordsPurgeData;
use Qiick\McpOAuth\Events\McpRevokedRecordsPurgedEvent;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\ConnectedAppsService;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\PendingRevocationsService;

/**
 * Retention: what was revoked
 * more than `revoked_retention_days` (90) ago is deleted, and nothing sooner.
 * A row is kept for the full window: at exactly 90 days it stays.
 *
 * - **Clients** the package registered whose `revoked_at` is past the cutoff,
 *   with their codes and tokens. A product's own Passport client (no
 *   metadata row) is never touched.
 * - **Grants**, through GrantStoreContract::purgeRevokedBefore(): the product deletes
 *   its own rows and may keep those it holds for its own reasons.
 * - **Consent records** past their `retention_until`. For approvals still
 *   open, use the product's revocation time when known.
 *
 * A dry run counts the package's rows and leaves the product's grants alone.
 *
 * @internal
 */
final class PurgeRevokedRecordsAction
{
    public function __construct(
        private readonly GrantStoreContract $grantStore,
        private readonly DeleteClientAction $deleteClient,
        private readonly ConfigRepository $config,
        private readonly Dispatcher $events,
        private readonly StartConsentRetentionAction $startConsentRetention,
    ) {}

    public function execute(bool $isDryRun): RevokedRecordsPurgeData
    {
        $retentionDays = BoundedPositiveInt::require(
            $this->config->get('mcp-oauth.revoked_retention_days'),
            'revoked_retention_days',
            BoundedPositiveInt::REVOKED_RETENTION_DAYS_MAX,
        );
        $now = CarbonImmutable::instance(Date::now('UTC'));
        $cutoff = $now->subDays($retentionDays);

        $clientCount = $this->purgeClients($cutoff, $isDryRun);
        $consentRecordCount = $this->purgeConsentRecords($now, $cutoff, $isDryRun);
        $bindingCount = $this->purgeBindings($cutoff, $isDryRun);

        if ($isDryRun) {
            return new RevokedRecordsPurgeData($clientCount, null, $consentRecordCount, $cutoff->toDateTimeImmutable(), $bindingCount);
        }

        // Never a grant a Connected apps revoke still has to record: each was revoked after its
        // operation opened, so the oldest open operation bounds the cutoff.
        $oldestOperation = PendingRevocationsService::oldestOpenedAt();
        $historyCutoff = $this->grantStore instanceof RevokedGrantHistoryContract
            ? $now->subDays(max($retentionDays, ConnectedAppsService::historyWindowDays()))->toDateTimeImmutable()
            : $cutoff->toDateTimeImmutable();
        $grantCutoff = $oldestOperation === null ? $historyCutoff : min($historyCutoff, $oldestOperation);
        $grantCount = $this->grantStore->purgeRevokedBefore($grantCutoff);

        $this->events->dispatch(new McpRevokedRecordsPurgedEvent(
            clientCount: $clientCount,
            grantCount: $grantCount,
            consentRecordCount: $consentRecordCount,
            cutoff: $cutoff->toDateTimeImmutable(),
        ));

        return new RevokedRecordsPurgeData($clientCount, $grantCount, $consentRecordCount, $cutoff->toDateTimeImmutable(), $bindingCount);
    }

    private function purgeBindings(CarbonImmutable $cutoff, bool $isDryRun): int
    {
        $retiredBindings = GrantBindingsService::query()->where(static fn (Builder $expired): Builder => $expired
            ->where('revoked_at', '<', $cutoff)->orWhere('expires_at', '<', $cutoff));

        if ($isDryRun) {
            // The client purge deletes all of its bindings before this sweep.
            return $retiredBindings->whereNotExists($this->expiredClients($cutoff)->selectRaw('1')
                ->whereColumn((new OAuthClientMetadata)->qualifyColumn('client_id'), GrantBindingData::TABLE.'.client_id')->toBase())->count();
        }

        $deletedCount = 0;

        foreach ((clone $retiredBindings)->select('grant_id')->lazyById(column: 'grant_id') as $binding) {
            $deletedCount += (clone $retiredBindings)->where('grant_id', $binding->grant_id)->delete();
        }

        return $deletedCount;
    }

    private function purgeClients(CarbonImmutable $cutoff, bool $isDryRun): int
    {
        $expiredClients = $this->expiredClients($cutoff);

        if ($isDryRun) {
            return $expiredClients->count();
        }

        $deletedCount = 0;

        $rowsPerChunk = 100;

        // A page at a time (F9): deleting behind the key cursor is safe. The
        // count is of the clients deleted, not of those counted beforehand.
        $expiredClients->select(['id', 'client_id'])->chunkById($rowsPerChunk, function (Collection $metadataRows) use (&$deletedCount): void {
            foreach ($metadataRows as $metadataRow) {
                /** @var string $clientId client ids are UUID strings */
                $clientId = $metadataRow->getAttribute('client_id');
                $this->deleteClient->execute($clientId);
                $deletedCount++;
            }
        });

        return $deletedCount;
    }

    /** @return EloquentBuilder<OAuthClientMetadata> */
    private function expiredClients(CarbonImmutable $cutoff): EloquentBuilder
    {
        return OAuthClientMetadata::query()->where('revoked_at', '<', $cutoff);
    }

    private function purgeConsentRecords(CarbonImmutable $now, CarbonImmutable $cutoff, bool $isDryRun): int
    {
        // Mass queries: the model refuses update and delete, which guard the evidence from app code.
        $expiredRecords = OAuthConsentRecord::query()->where('retention_until', '<', $now);

        // The SQL dates have second precision, including the comparison to now.
        $previewCount = $this->reconcileInactiveGrants($now, $cutoff->startOfSecond(), $isDryRun);

        if ($isDryRun) {
            return $expiredRecords->useWritePdo()->count() + $previewCount;
        }

        $expiredCount = 0;

        $rowsPerChunk = 100;

        // A page of keys at a time (F9), so a backlog never locks the table.
        // Each delete checks the deadline again: one extended since the page
        // was read keeps its evidence.
        $expiredRecords->select('id')->chunkById($rowsPerChunk, static function (Collection $expiredPage) use ($now, &$expiredCount): void {
            $expiredCount += OAuthConsentRecord::query()
                ->whereKey($expiredPage->modelKeys())
                ->where('retention_until', '<', $now)
                ->toBase()
                ->delete();
        });

        return $expiredCount;
    }

    /** Reconcile open approvals in bounded pages, or count those that reconciliation would expire. */
    private function reconcileInactiveGrants(CarbonImmutable $now, CarbonImmutable $cutoff, bool $isDryRun): int
    {
        $openApprovals = OAuthConsentRecord::query()->useWritePdo()
            ->where('decision', 'approved')
            ->whereNull('retention_until')
            ->whereNotNull('grant_id');

        // Keep a fixed upper bound so new grants cannot extend this pass.
        $lastGrantId = (clone $openApprovals)->orderByDesc('grant_id')->value('grant_id');

        if ($lastGrantId === null) {
            return 0;
        }

        // Page by distinct grant ID so approvals for the same grant share a lookup.
        $grantsPerPage = 1000;
        $previewCount = 0;
        (clone $openApprovals)->where('grant_id', '<=', $lastGrantId)->select('grant_id')->distinct()
            ->chunkById($grantsPerPage, function (Collection $page) use ($now, $cutoff, $isDryRun, $openApprovals, &$previewCount): void {
                /** @var list<string> $grantIds the query keeps approvals with a grant */
                $grantIds = $page->pluck('grant_id')->all();
                $grants = $this->grantStore instanceof BatchGrantLookupContract ? $this->grantStore->findMany($grantIds) : [];
                $expiredGrantIds = [];

                foreach ($grantIds as $grantId) {
                    // Confirm a batch miss before treating the grant as missing.
                    $grant = $grants[$grantId] ?? $this->grantStore->find($grantId);

                    if ($grant?->isRevoked === false) {
                        continue;
                    }

                    if (! $isDryRun) {
                        GrantBindingsService::retire(GrantBindingsService::query()->where('grant_id', $grantId), $grant?->revocationReason);
                        $this->startConsentRetention->execute($grantId, $grant->revokedAt ?? $now);

                        continue;
                    }

                    // Reconciliation starts retention at revocation, with the same strict cutoff as the delete.
                    if ($grant?->revokedAt !== null && $grant->revokedAt < $cutoff) {
                        $expiredGrantIds[] = $grantId;
                    }
                }

                if ($expiredGrantIds !== []) {
                    $previewCount += (clone $openApprovals)->whereIn('grant_id', $expiredGrantIds)->count();
                }
            }, column: 'grant_id');

        return $previewCount;
    }
}
