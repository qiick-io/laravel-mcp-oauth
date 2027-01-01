<?php

declare(strict_types=1);

namespace Qiick\McpOAuth;

use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\ResponseTypes\BearerTokenResponse;
use Qiick\McpOAuth\Bridge\ProtectsTokenEncryptionKeyTrait;
use SensitiveParameter;

/**
 * Token endpoint JSON body for MCP OAuth. League’s stock Bearer response omits
 * `scope`. Include the issued wire scopes in the body.
 *
 * @internal
 */
final class McpBearerTokenResponse extends BearerTokenResponse
{
    use ProtectsTokenEncryptionKeyTrait;

    /**
     * @return array{scope: string}
     */
    protected function getExtraParams(#[SensitiveParameter] AccessTokenEntityInterface $accessToken): array
    {
        $scopeIdentifiers = array_map(
            static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
            $accessToken->getScopes(),
        );

        return [
            'scope' => implode(' ', $scopeIdentifiers),
        ];
    }
}
