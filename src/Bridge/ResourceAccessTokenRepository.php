<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Laravel\Passport\Bridge\AccessTokenRepository;
use Laravel\Passport\Passport;
use Laravel\Passport\Token;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use Qiick\McpOAuth\Data\AccessTokenClaimsData;
use Qiick\McpOAuth\Data\TokenResourceSelectionData;
use Qiick\McpOAuth\Internal\GrantBindingColumn;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * League asks to retire the refresh's source access token. Retire this
 * grant's tokens for the selected audience instead so another audience
 * stays usable. The family repository still revokes every audience on reuse.
 *
 * @internal
 */
final class ResourceAccessTokenRepository extends AccessTokenRepository
{
    private readonly SensitiveParameterValue $config;

    public function __construct(Dispatcher $events, #[SensitiveParameter] ConfigRepository $config)
    {
        parent::__construct($events);
        $this->config = new SensitiveParameterValue($config);
    }

    /**
     * An MCP client's token gets the RFC 9068 claims whatever the key source;
     * the product's own clients keep Passport's token, managed-signed when the
     * keys are managed.
     */
    public function getNewToken(ClientEntityInterface $clientEntity, array $scopes, ?string $userIdentifier = null): AccessTokenEntityInterface
    {
        $server = app(McpOAuthServer::class);
        $userIdentifier = $userIdentifier === '' ? null : $userIdentifier;
        $wireClientId = OAuthClientMetadata::wireClientIdOf($clientEntity->getIdentifier());
        $claims = $wireClientId === null
            ? null
            : new AccessTokenClaimsData(
                $server->issuer(),
                // The audience BindAccessTokenAction writes on the row.
                TokenResourceSelectionData::from(request())->identifier ?? $server->resourceIdentifier(),
                $userIdentifier === null ? $wireClientId : PassportUserIdentifier::pseudonym($userIdentifier),
                $wireClientId,
            );

        $isManagedKey = $server->passportKeySource() === 'managed';

        if ($claims !== null || $isManagedKey) {
            return new McpOAuthAccessToken($userIdentifier, $scopes, $clientEntity, $claims, $isManagedKey);
        }

        return parent::getNewToken($clientEntity, $scopes, $userIdentifier);
    }

    public function isAccessTokenRevoked(string $tokenId): bool
    {
        return Passport::token()->newQuery()->useWritePdo()->whereKey($tokenId)->where('revoked', false)->doesntExist();
    }

    public function revokeAccessToken(string $tokenId): void
    {
        $selection = TokenResourceSelectionData::from(request());

        if ($selection?->grantId === null) {
            parent::revokeAccessToken($tokenId);

            return;
        }

        /** @var Token|null $sourceToken League validated it, but the product can remove it concurrently */
        $sourceToken = Passport::token()->newQuery()->useWritePdo()->find($tokenId);
        /** @var ConfigRepository $config */
        $config = $this->config->getValue();
        $bindingColumn = GrantBindingColumn::from($config);
        $binding = $sourceToken?->getAttribute($bindingColumn);

        if ($sourceToken === null || (! is_string($binding) && ! is_int($binding))) {
            throw OAuthServerException::invalidRefreshToken('Token has been revoked');
        }

        $tokens = Passport::token()->newQuery()->useWritePdo()
            ->where('client_id', $sourceToken->getAttribute('client_id'))
            ->where('user_id', $sourceToken->getAttribute('user_id'))
            ->where($bindingColumn, $binding)
            ->where('audience', $selection->identifier)
            ->where('revoked', false)
            // shortcut: read whole, in one statement, so the revocation acts on one snapshot and no
            // scope sort can skip a token; each token is then revoked on its own. Page this read if one
            // grant's tokens for one resource ever outgrow one result set.
            ->get(['id', 'audience']);

        foreach ($tokens as $token) {
            // The audience comparison is case-sensitive on every supported database.
            $identifier = $token->getKey();

            if (is_string($identifier) && $token->getAttribute('audience') === $selection->identifier) {
                parent::revokeAccessToken($identifier);
            }
        }
    }
}
