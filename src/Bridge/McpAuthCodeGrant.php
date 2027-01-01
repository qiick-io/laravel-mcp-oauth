<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use DateInterval;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use Psr\Http\Message\ServerRequestInterface;
use Qiick\McpOAuth\RedirectUriGuard;
use SensitiveParameter;

/**
 * Gives League the same registration match as the MCP middleware, including
 * HTTP localhost. League still binds the original URI to the issued code.
 *
 * @internal
 */
final class McpAuthCodeGrant extends AuthCodeGrant
{
    use ProtectsGrantKeysTrait;

    public function __construct(
        AuthCodeRepositoryInterface $authCodes,
        RefreshTokenRepositoryInterface $refreshTokens,
        DateInterval $authCodeTtl,
        private readonly RedirectUriGuard $redirectUriGuard,
    ) {
        parent::__construct($authCodes, $refreshTokens, $authCodeTtl);
    }

    public function respondToAccessTokenRequest(
        #[SensitiveParameter] ServerRequestInterface $request,
        #[SensitiveParameter] ResponseTypeInterface $responseType,
        DateInterval $accessTokenTTL,
    ): ResponseTypeInterface {
        return parent::respondToAccessTokenRequest($request, $responseType, $accessTokenTTL);
    }

    protected function validateRedirectUri(string $redirectUri, ClientEntityInterface $client, #[SensitiveParameter] ServerRequestInterface $request): void
    {
        if (! $this->redirectUriGuard->hasRegisteredRedirectUri((array) $client->getRedirectUri(), $redirectUri)) {
            $this->getEmitter()->emit(new RequestEvent(RequestEvent::CLIENT_AUTHENTICATION_FAILED, $request));

            throw OAuthServerException::invalidClient($request);
        }
    }
}
