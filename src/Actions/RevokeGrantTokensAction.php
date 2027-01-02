<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Internal\GrantBindingColumn;
use Qiick\McpOAuth\Internal\KeysetPages;
use Qiick\McpOAuth\Models\OAuthAuthCodeExchange;
use Qiick\McpOAuth\Services\GrantBindingsService;

/**
 * Revokes every access token bound to a grant (the binding column holds
 * GrantStoreContract::bindingKey()) and the refresh tokens issued with them. The
 * grant itself is the caller's to revoke, first, so a token still being
 * bound finds it revoked (BindAccessTokenAction).
 *
 * @internal
 */
final class RevokeGrantTokensAction
{
    public function __construct(
        private readonly GrantStoreContract $grantStore,
        private readonly ConfigRepository $config,
        private readonly StartConsentRetentionAction $startConsentRetention,
    ) {}

    public function execute(GrantRecordData $grant, RevocationReasonEnum $reason): void
    {
        $this->disableCredentials($grant, $reason);
        $this->startConsentRetention->execute($grant->id, $grant->revokedAt);
    }

    /** Disable issuance and existing credentials while the caller holds the client lock. */
    public function disableCredentials(GrantRecordData $grant, RevocationReasonEnum $reason): void
    {
        GrantBindingsService::retire(GrantBindingsService::query()->where('grant_id', $grant->id), $reason);

        $this->revokePassportCredentials($grant);
    }

    /** Leaves the grant and its binding alone if bookkeeping could not be completed. */
    public function revokePassportCredentials(GrantRecordData $grant): void
    {
        $this->revokePassportTokens($grant);

        Passport::authCode()->newQuery()->whereIn('id', OAuthAuthCodeExchange::query()
            ->where('grant_id', $grant->id)
            ->select('auth_code_id'))->update(['revoked' => true]);

    }

    /** Revokes the token family without relying on the package bookkeeping tables. */
    private function revokePassportTokens(GrantRecordData $grant): void
    {
        // Ids read first: MySQL refuses an UPDATE whose subquery reads the same table (error 1093).
        // shortcut: the id set is read whole, in one statement, so every write acts on one snapshot; page this read too if a grant's token list ever outgrows one result set.
        $grantAccessTokenPages = KeysetPages::current()->chunks(Passport::token()->newQuery()->useWritePdo()
            ->where('client_id', $grant->clientId)
            ->where(GrantBindingColumn::from($this->config), $this->grantStore->bindingKey($grant))
            ->pluck('id')
            ->all());

        // Every refresh token before any access token: erasure and revocation lock in that order.
        foreach ($grantAccessTokenPages as $grantAccessTokenIds) {
            Passport::refreshToken()->newQuery()->whereIn('access_token_id', $grantAccessTokenIds)->update(['revoked' => true]);
        }

        foreach ($grantAccessTokenPages as $grantAccessTokenIds) {
            Passport::token()->newQuery()->whereIn('id', $grantAccessTokenIds)->update(['revoked' => true]);
        }
    }

    /** The caller holds the client metadata lock in a transaction on the Passport primary. */
    public function revokeForClient(string $clientId, RevocationReasonEnum $reason): void
    {
        GrantBindingsService::retire(GrantBindingsService::query()->where('client_id', $clientId), $reason);

        Passport::refreshToken()->newQuery()
            ->whereIn('access_token_id', Passport::token()->newQuery()->select('id')->where('client_id', $clientId))
            ->update(['revoked' => true]);
        Passport::token()->newQuery()->where('client_id', $clientId)->update(['revoked' => true]);
        Passport::authCode()->newQuery()->where('client_id', $clientId)->update(['revoked' => true]);

        $this->startConsentRetention->forClient($clientId);
    }
}
