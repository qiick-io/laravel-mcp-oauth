<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Contracts\Auth\Authenticatable;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpClientBlockedEvent;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Services\GrantBindingsService;

/**
 * An admin blocks a client: in one transaction the client is
 * revoked, its metadata row marked (`revocation_reason = admin`, which
 * starts the retention clock), every grant it holds revoked through the
 * product's GrantStoreContract, and every access token, refresh token and auth code
 * it holds revoked. The next consent, token request and `/mcp` call fail.
 *
 * Dispatches {@see McpClientBlockedEvent} after the commit.
 *
 * @internal
 */
final class BlockClientAction
{
    public function __construct(
        private readonly GrantStoreContract $grantStore,
        private readonly AuditLoggerContract $auditLogger,
    ) {}

    public function execute(Client $client, ?Authenticatable $actor): void
    {
        /** @var string $clientId Passport client ids are UUID strings */
        $clientId = $client->getKey();
        $actorIdentifier = $actor === null ? null : PassportUserIdentifier::of($actor);

        $client->getConnection()->transaction(function () use ($client, $clientId, $actor, $actorIdentifier): void {
            $client->forceFill(['revoked' => true])->save();

            OAuthClientMetadata::query()
                ->where('client_id', $clientId)
                ->whereNull('revoked_at')
                ->update(['revoked_at' => now(), 'revocation_reason' => RevocationReasonEnum::Admin->value]);

            Passport::refreshToken()->newQuery()
                ->whereIn('access_token_id', Passport::token()->newQuery()->select('id')->where('client_id', $clientId))
                ->update(['revoked' => true]);
            Passport::token()->newQuery()->where('client_id', $clientId)->update(['revoked' => true]);
            Passport::authCode()->newQuery()->where('client_id', $clientId)->update(['revoked' => true]);

            GrantBindingsService::retire(GrantBindingsService::query()->where('client_id', $clientId));
            $this->grantStore->revokeAllForClient($clientId, $actorIdentifier, RevocationReasonEnum::Admin);
            $this->auditLogger->record('oauth_client_blocked', $actor, null, ['client_id' => $clientId]);
        });

        event(new McpClientBlockedEvent($clientId, $actorIdentifier));
    }
}
