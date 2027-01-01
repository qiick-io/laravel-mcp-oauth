<?php

declare(strict_types=1);

use GuzzleHttp\Psr7\Response;
use Laravel\Passport\Bridge\AccessToken;
use Laravel\Passport\Bridge\Client;
use Laravel\Passport\Bridge\RefreshToken;
use Laravel\Passport\Bridge\Scope;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use Qiick\McpOAuth\McpBearerTokenResponse;
use Qiick\McpOAuth\McpOAuthServer;

/**
 * Token JSON must name the issued wire scope(s).
 */
it('adds a space-separated scope field from the access token scopes', function (): void {
    $accessToken = new AccessToken(
        'user-1',
        [new Scope(McpOAuthServer::WIRE_SCOPE), new Scope('extra:scope')],
        new Client('client-1', 'Test', redirectUri: [], isConfidential: false),
    );

    $method = new ReflectionMethod(McpBearerTokenResponse::class, 'getExtraParams');

    expect($method->invoke(new McpBearerTokenResponse, $accessToken))->toBe([
        'scope' => McpOAuthServer::WIRE_SCOPE.' extra:scope',
    ]);
});

it('emits an empty scope string when the access token has no scopes', function (): void {
    $accessToken = new AccessToken(
        'user-1',
        [],
        new Client('client-1', 'Test', redirectUri: [], isConfidential: false),
    );

    $method = new ReflectionMethod(McpBearerTokenResponse::class, 'getExtraParams');

    expect($method->invoke(new McpBearerTokenResponse, $accessToken))->toBe([
        'scope' => '',
    ]);
});

it('registers McpBearerTokenResponse as Passport authorization server response type', function (): void {
    expect(Passport::$authorizationServerResponseType)->toBeInstanceOf(McpBearerTokenResponse::class);
});

it('refuses to issue a refresh token when no encryption key was set', function (): void {
    $expiry = new DateTimeImmutable('+1 hour');
    $accessToken = Mockery::mock(AccessTokenEntityInterface::class, [
        'getExpiryDateTime' => $expiry,
        'toString' => 'example-access-token',
        'getClient' => new Client('client-1', 'Test'),
        'getIdentifier' => 'access-1',
        'getScopes' => [],
        'getUserIdentifier' => 'user-1',
    ]);
    $refreshToken = new RefreshToken;
    $refreshToken->setIdentifier('refresh-1');
    $refreshToken->setExpiryDateTime($expiry);
    $response = new McpBearerTokenResponse;
    $response->setAccessToken($accessToken);
    $response->setRefreshToken($refreshToken);

    expect(fn () => $response->generateHttpResponse(new Response))
        ->toThrow(LogicException::class, 'Encryption key not set when attempting to encrypt');
});
