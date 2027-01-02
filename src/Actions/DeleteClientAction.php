<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Laravel\Passport\Passport;
use Qiick\McpOAuth\Internal\KeysetPages;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\PendingRevocationsService;

/**
 * Deletes a client the package registered with everything Passport keeps
 * for it: its codes, access tokens and their refresh tokens, and its
 * `oauth_client_metadata` and revocation lock rows. Passport's tables have no foreign keys, so
 * nothing would cascade on its own.
 *
 * Not a full cascade: the client's consent records and auth-code exchanges
 * stay. They hold no credential, and their own retention removes them
 * (`retention_until` in mcp-oauth:prune-revoked, and
 * mcp-oauth:prune-auth-code-exchanges).
 *
 * @internal
 */
final class DeleteClientAction
{
    public function execute(string $clientId): void
    {
        Passport::client()->getConnection()->transaction(fn () => $this->delete($clientId));
    }

    private function delete(string $clientId): void
    {
        PendingRevocationsService::lockClient($clientId);

        // Ids read first, a page at a time: MySQL refuses an UPDATE or DELETE whose subquery reads
        // the same table, and a widely used client has too many tokens for one statement.
        KeysetPages::current()->each(Passport::token()->newQuery()->useWritePdo()->where('client_id', $clientId)->toBase(), 'id', static function (array $accessTokenIds): void {
            Passport::refreshToken()->newQuery()->whereIn('access_token_id', $accessTokenIds)->delete();
            Passport::token()->newQuery()->whereIn('id', $accessTokenIds)->delete();
        });
        Passport::authCode()->newQuery()->where('client_id', $clientId)->delete();
        GrantBindingsService::query()->where('client_id', $clientId)->delete();
        OAuthClientMetadata::query()->where('client_id', $clientId)->delete();
        PendingRevocationsService::query()->where('id', $clientId)->whereNull('grant_id')->delete();
        Passport::client()->newQuery()->whereKey($clientId)->delete();
    }
}
