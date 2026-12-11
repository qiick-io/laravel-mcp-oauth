<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Support\Str;
use Laravel\Passport\Bridge\AccessTokenRepository;
use Laravel\Passport\Passport;
use Laravel\Passport\Token;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use Qiick\McpOAuth\Data\AccessTokenClaimsData;
use Qiick\McpOAuth\Data\TokenResourceSelectionData;
use Qiick\McpOAuth\Internal\GrantBindingColumn;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use RuntimeException;

/**
 * League asks to retire the refresh's source access token. Retire this
 * grant's tokens for the selected audience instead so another audience
 * stays usable. The family repository still revokes every audience on reuse.
 *
 * @internal
 */
final class ResourceAccessTokenRepository extends AccessTokenRepository
{
    /** Separates this pseudonym from any other HMAC of the application key. */
    private const string SUBJECT_CONTEXT = 'mcp-oauth:access-token-subject:';

    public function __construct(Dispatcher $events, private readonly ConfigRepository $config)
    {
        parent::__construct($events);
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
        $clientIdentifier = $clientEntity->getIdentifier();
        // The package registers UUID clients only; a product client with
        // another key must not reach PostgreSQL's uuid column.
        $claims = Str::isUuid($clientIdentifier) && OAuthClientMetadata::isRegisteredClient($clientIdentifier)
            ? new AccessTokenClaimsData(
                $server->issuer(),
                // The audience BindAccessTokenAction writes on the row.
                TokenResourceSelectionData::from(request())->identifier ?? $server->resourceIdentifier(),
                $userIdentifier === null ? $clientIdentifier : $this->subjectOf($userIdentifier),
            )
            : null;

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
        $bindingColumn = GrantBindingColumn::from($this->config);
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
            ->get(['id', 'audience']);

        foreach ($tokens as $token) {
            // The audience comparison is case-sensitive on every supported database.
            $identifier = $token->getKey();

            if (is_string($identifier) && $token->getAttribute('audience') === $selection->identifier) {
                parent::revokeAccessToken($identifier);
            }
        }
    }

    /**
     * A stable pseudonym, so the token readable by the client never carries
     * the product's internal user key (RFC 9068 §6 privacy). Nothing reads
     * it back: the resource server finds the user on the token row.
     */
    private function subjectOf(string $userIdentifier): string
    {
        $appKey = $this->config->get('app.key');

        if (! is_string($appKey) || $appKey === '') {
            throw new RuntimeException('An MCP access token subject needs the application key.');
        }

        return hash_hmac('sha256', self::SUBJECT_CONTEXT.$userIdentifier, $appKey);
    }
}
