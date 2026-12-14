<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Carbon\CarbonImmutable;
use DateTimeInterface;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Date;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use Qiick\McpOAuth\Models\OAuthConsentRecord;

/**
 * Starts retention when an approval's grant is revoked. A later revoke or
 * reconciliation cannot extend a deadline that has already been set.
 *
 * @internal
 */
final readonly class StartConsentRetentionAction
{
    public function __construct(private ConfigRepository $config) {}

    public function execute(string $grantId, ?DateTimeInterface $revokedAt): void
    {
        $this->start(OAuthConsentRecord::query()->where('grant_id', $grantId), $revokedAt ?? Date::now('UTC'));
    }

    public function forClient(string $clientId): void
    {
        $this->start(OAuthConsentRecord::query()->where('client_id', $clientId), Date::now('UTC'));
    }

    /** @param  Builder<OAuthConsentRecord>  $records */
    private function start(Builder $records, DateTimeInterface $revokedAt): void
    {
        $retentionDays = BoundedPositiveInt::require(
            $this->config->get('mcp-oauth.revoked_retention_days'),
            'revoked_retention_days',
            BoundedPositiveInt::REVOKED_RETENTION_DAYS_MAX,
        );

        $records->where('decision', 'approved')->whereNull('retention_until')
            ->update(['retention_until' => CarbonImmutable::instance($revokedAt)->utc()->addDays($retentionDays)]);
    }
}
