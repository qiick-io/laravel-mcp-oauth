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
        private readonly RevokeGrantTokensAction $revokeGrantTokens,
    ) {}

    /** A source restriction protects a batch selection against later reclassification. */
    public function execute(Client $client, ?Authenticatable $actor, ?string $requiredRegistrationSource = null): bool
    {
        /** @var string $clientId Passport client ids are UUID strings */
        $clientId = $client->getKey();
        $actorIdentifier = $actor === null ? null : PassportUserIdentifier::of($actor);

        /** @var bool $wasBlocked Laravel 12 types transaction() as mixed. */
        $wasBlocked = $client->getConnection()->transaction(function () use ($client, $clientId, $actor, $actorIdentifier, $requiredRegistrationSource): bool {
            if ($requiredRegistrationSource !== null && OAuthClientMetadata::query()
                ->where('client_id', $clientId)
                ->where('registration_source', $requiredRegistrationSource)
                ->whereNull('revoked_at')
                ->lockForUpdate()
                ->first() === null) {
                return false;
            }

            $client->forceFill(['revoked' => true])->save();

            OAuthClientMetadata::query()
                ->where('client_id', $clientId)
                ->whereNull('revoked_at')
                ->update(['revoked_at' => now('UTC'), 'revocation_reason' => RevocationReasonEnum::Admin->value]);

            $this->revokeGrantTokens->revokeForClient($clientId, RevocationReasonEnum::Admin);
            $this->grantStore->revokeAllForClient($clientId, $actorIdentifier, RevocationReasonEnum::Admin);
            $this->auditLogger->record('oauth_client_blocked', $actor, null, ['client_id' => $clientId]);

            return true;
        });

        if ($wasBlocked) {
            event(new McpClientBlockedEvent($clientId, $actorIdentifier));
        }

        return $wasBlocked;
    }
}
