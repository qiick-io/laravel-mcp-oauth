<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Date;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\RevokedRecordsPurgeData;
use Qiick\McpOAuth\Events\McpRevokedRecordsPurgedEvent;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\PendingRevocationsService;

/**
 * Retention (decisions of 2026-11-22): what was revoked
 * more than `revoked_retention_days` (90) ago is deleted, and nothing sooner.
 * A row is kept for the full window: at exactly 90 days it stays.
 *
 * - **Clients** the package registered whose `revoked_at` is past the cutoff,
 *   with their codes and tokens. A product's own Passport client (no
 *   metadata row) is never touched.
 * - **Grants**, through GrantStoreContract::purgeRevokedBefore(): the product deletes
 *   its own rows and may keep those it holds for its own reasons.
 * - **Consent records** past their `retention_until`. An approval whose grant
 *   is revoked or gone gets its clock started when the purge first observes it.
 *
 * A dry run counts the package's rows and leaves the product's grants alone.
 *
 * @internal
 */
final class PurgeRevokedRecordsAction
{
    private const int OPEN_APPROVALS_PER_RUN = 1000;

    private const string OPEN_APPROVAL_CURSOR_KEY = 'mcp-oauth:retention:v1:open-approval-cursor';

    public function __construct(
        private readonly GrantStoreContract $grantStore,
        private readonly DeleteClientAction $deleteClient,
        private readonly ConfigRepository $config,
        private readonly Dispatcher $events,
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
        $consentRecordCount = $this->purgeConsentRecords($now, $retentionDays, $isDryRun);
        $bindingCount = $this->purgeBindings($cutoff->utc(), $isDryRun);

        if ($isDryRun) {
            return new RevokedRecordsPurgeData($clientCount, null, $consentRecordCount, $cutoff->toDateTimeImmutable(), $bindingCount);
        }

        // Never a grant a Connected apps revoke still has to record: each was revoked after its
        // operation opened, so the oldest open operation bounds the cutoff.
        $oldestOperation = PendingRevocationsService::oldestOpenedAt();
        $grantCutoff = $oldestOperation === null ? $cutoff->toDateTimeImmutable() : min($cutoff->toDateTimeImmutable(), $oldestOperation);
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
            return $retiredBindings->count();
        }

        $deletedCount = 0;

        foreach ((clone $retiredBindings)->select('grant_id')->lazyById(column: 'grant_id') as $binding) {
            $deletedCount += (clone $retiredBindings)->where('grant_id', $binding->grant_id)->delete();
        }

        return $deletedCount;
    }

    private function purgeClients(CarbonImmutable $cutoff, bool $isDryRun): int
    {
        $expiredClients = OAuthClientMetadata::query()->where('revoked_at', '<', $cutoff);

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

    private function purgeConsentRecords(CarbonImmutable $now, int $retentionDays, bool $isDryRun): int
    {
        // Mass queries: the model refuses update and delete, which guard the evidence from app code.
        $expiredRecords = OAuthConsentRecord::query()->where('retention_until', '<', $now);

        if ($isDryRun) {
            return $expiredRecords->count();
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

        $this->startRetentionForInactiveGrants($now, $retentionDays);

        return $expiredCount;
    }

    /** Advance through open approvals across runs so active grants cannot starve later ones. */
    private function startRetentionForInactiveGrants(CarbonImmutable $now, int $retentionDays): void
    {
        $cursor = Cache::get(self::OPEN_APPROVAL_CURSOR_KEY);
        $openApprovals = OAuthConsentRecord::query()
            ->where('decision', 'approved')
            ->whereNull('retention_until')
            ->whereNotNull('grant_id')
            ->orderBy('id')
            ->limit(self::OPEN_APPROVALS_PER_RUN);

        if (is_string($cursor)) {
            $openApprovals->where('id', '>', $cursor);
        }

        $approvals = $openApprovals->get(['id', 'grant_id']);

        foreach ($approvals as $approval) {
            /** @var string $grantId the query keeps approvals with a grant */
            $grantId = $approval->getAttribute('grant_id');

            $grant = $this->grantStore->find($grantId);

            if ($grant?->isRevoked !== false) {
                GrantBindingsService::retire(GrantBindingsService::query()->where('grant_id', $grantId), $grant?->revocationReason);
                OAuthConsentRecord::query()->whereKey($approval->getKey())->whereNull('retention_until')
                    ->update(['retention_until' => $now->addDays($retentionDays)]);
            }
        }

        $lastApprovalId = $approvals->last()?->getKey();

        if ($approvals->count() === self::OPEN_APPROVALS_PER_RUN && is_string($lastApprovalId)) {
            Cache::forever(self::OPEN_APPROVAL_CURSOR_KEY, $lastApprovalId);
        } else {
            Cache::forget(self::OPEN_APPROVAL_CURSOR_KEY);
        }
    }
}
