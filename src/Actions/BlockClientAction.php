<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Contracts\Auth\Authenticatable;
use Laravel\Passport\Client;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpClientBlockedEvent;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Models\OAuthClientMetadata;

/**
 * An admin blocks a client: in one transaction, under the client's metadata
 * lock, every grant it holds is revoked through the product's GrantStoreContract
 * first, then the client is revoked, its metadata row marked
 * (`revocation_reason = admin`, which starts the retention clock), and every
 * access token, refresh token and auth code it holds revoked. The next consent, token request and `/mcp` call fail.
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
        private readonly RevokeGrantTokensAction $revokeGrantTokens,
    ) {}

    public function execute(Client $client, ?Authenticatable $actor): void
    {
        /** @var string $clientId Passport client ids are UUID strings */
        $clientId = $client->getKey();
        $actorIdentifier = $actor === null ? null : PassportUserIdentifier::of($actor);

        $client->getConnection()->transaction(function () use ($client, $clientId, $actor, $actorIdentifier): void {
            // Approval and pruning hold the metadata lock before touching Passport rows.
            OAuthClientMetadata::lockForGrantWrite($clientId);
            // The product's grant rows before any Passport row: a product erasure locks its grant rows
            // and then deletes Passport rows, so the reverse order here could deadlock with it.
            $this->grantStore->revokeAllForClient($clientId, $actorIdentifier, RevocationReasonEnum::Admin);
            $client->forceFill(['revoked' => true])->save();

            OAuthClientMetadata::query()
                ->where('client_id', $clientId)
                ->whereNull('revoked_at')
                ->update(['revoked_at' => now('UTC'), 'revocation_reason' => RevocationReasonEnum::Admin->value]);

            $this->revokeGrantTokens->revokeForClient($clientId, RevocationReasonEnum::Admin);
            $this->auditLogger->record('oauth_client_blocked', $actor, null, ['client_id' => $clientId]);
        });

        event(new McpClientBlockedEvent($clientId, $actorIdentifier === null ? null : PassportUserIdentifier::pseudonym($actorIdentifier)));
    }
}
