<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Exception\OAuthServerException;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\TokenResourceSelectionData;
use Qiick\McpOAuth\Internal\ConsumedAuthCodeGrant;
use Qiick\McpOAuth\Internal\GrantBindingColumn;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Services\GrantBindingsService;

/**
 * Binds a freshly issued access token to the grant it acts under and to its
 * audience. Runs synchronously on Passport's
 * AccessTokenCreated, for the code exchange and every refresh alike, so the
 * token is bound before the response reaches the client.
 *
 * Only tokens of MCP clients (those with an `oauth_client_metadata` row, which
 * DCR writes) are bound; the product's own Passport clients, personal access
 * or not, are left alone. A code exchange or refresh supplies the exact
 * grant. The grant's {@see GrantStoreContract::bindingKey()}
 * goes into the configured binding
 * column. The audience is the validated RFC 8707 resource selected at the
 * token endpoint, or the MCP identifier for the MCP-only flow.
 *
 * A token with no user or no active grant (revoked between consent and the
 * exchange, or by a concurrent replay of its code) is revoked at once:
 * it could never authorize a call, and FamilyRevokingRefreshTokenRepository
 * refuses its refresh token. The grant sits behind the product's
 * GrantStoreContract, so no lock can be held on it; the order (bind, then read the
 * grant again) is what closes the race with a replay, because the replay
 * revokes the grant before it selects the grant's tokens.
 *
 * @internal
 */
final class BindAccessTokenAction
{
    public function __construct(
        private readonly GrantStoreContract $grantStore,
        private readonly McpOAuthServer $mcpOAuthServer,
        private readonly ConfigRepository $config,
        private readonly ConsumedAuthCodeGrant $consumedAuthCodeGrant,
        private readonly GrantBindingsService $grantBindings,
    ) {}

    public function execute(string $accessTokenId, ?string $userIdentifier, string $clientId): void
    {
        // Second guard: the endpoints already refuse clients the package did not register.
        if (! OAuthClientMetadata::isRegisteredClient($clientId)) {
            return;
        }

        $bindingColumn = GrantBindingColumn::from($this->config);
        $selection = TokenResourceSelectionData::from(request());
        $grantId = $this->consumedAuthCodeGrant->take();
        $grant = $grantId === null ? null : $this->grantStore->find($grantId);
        $accessTokenQuery = Passport::token()->newQuery()->whereKey($accessTokenId);

        if ($grant === null || $grant->isRevoked || $grant->clientId !== $clientId || $grant->userIdentifier !== $userIdentifier
            || $this->grantBindings->activeFor($grant) === null) {
            // Erasure removes the binding. Passport has already inserted its
            // access token, but League has not yet written the refresh token.
            if ($grantId === null || ! GrantBindingsService::query()->where('grant_id', $grantId)->exists()) {
                $accessTokenQuery->delete();

                throw OAuthServerException::invalidGrant();
            }

            $accessTokenQuery->update(['revoked' => true]);

            return;
        }

        $accessTokenQuery->update([
            $bindingColumn => $this->grantStore->bindingKey($grant),
            'audience' => $selection->identifier ?? $this->mcpOAuthServer->resourceIdentifier(),
        ]);

        // Bound first, then the grant read again: a concurrent replay of the
        // code either selects this token by its binding, or has already
        // revoked the grant, which this read then sees.
        $currentGrant = $this->grantStore->find($grant->id);

        if ($currentGrant?->isRevoked === false && $this->grantBindings->activeFor($currentGrant) !== null) {
            return;
        }

        if (! GrantBindingsService::query()->where('grant_id', $grant->id)->exists()) {
            $accessTokenQuery->delete();

            throw OAuthServerException::invalidGrant();
        }

        $accessTokenQuery->update(['revoked' => true]);
    }
}
