<?php

declare(strict_types=1);

use Defuse\Crypto\Key;
use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Foundation\Http\Middleware\ConvertEmptyStringsToNull;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptTrait;
use League\OAuth2\Server\Exception\OAuthServerException;
use Qiick\McpOAuth\Actions\RevokeTokenAction;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpRefreshTokenReusedEvent;
use Qiick\McpOAuth\Events\McpTokenRevokedEvent;
use Qiick\McpOAuth\Internal\KeysetPages;
use Qiick\McpOAuth\Internal\TokenEncryptionKeyService;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;

uses(AuthorizeFlowTestCase::class);

/**
 * `POST oauth/revoke` (RFC 7009, with
 * the 2026-11-23 decision on access tokens):
 *
 * - a refresh token revokes its family and the grant (RevocationReasonEnum::Client);
 * - an access token revokes itself and the refresh tokens issued with it, not
 *   the grant;
 * - always 200 for a token that is unknown, already dead or another client's;
 * - a revoked refresh token presented later is refused without being read as
 *   reuse.
 */
const REVOKE_INVALID_CLIENT_BODY = [
    'error' => 'invalid_client',
    'error_description' => 'Client authentication failed.',
];

const REVOKE_INVALID_REQUEST_BODY = [
    'error' => 'invalid_request',
    'error_description' => 'The request is missing a required parameter, repeats a parameter or is otherwise malformed.',
];

/**
 * @param  array<string, mixed>  $parameters
 * @param  array<string, string>  $headers
 */
function postRevoke(AuthorizeFlowTestCase $testCase, array $parameters, array $headers = []): TestResponse
{
    return $testCase->withHeaders(['Accept' => 'application/json', ...$headers])->post('/oauth/revoke', $parameters);
}

/**
 * @return array{access_token: string, refresh_token: string, user_id: string}
 */
function tokensFor(AuthorizeFlowTestCase $testCase, Client $client): array
{
    ['code' => $code, 'user' => $user] = $testCase->obtainAuthorizationCode($client);
    $response = $testCase->withHeaders(['Accept' => 'application/json'])
        ->post('/oauth/token', $testCase->codeExchange($client, $code))
        ->assertOk();

    return [
        'access_token' => (string) $response->json('access_token'),
        'refresh_token' => (string) $response->json('refresh_token'),
        'user_id' => (string) $user->getKey(),
    ];
}

function refreshWith(AuthorizeFlowTestCase $testCase, Client $client, string $refreshToken): TestResponse
{
    return $testCase->withHeaders(['Accept' => 'application/json'])->post('/oauth/token', [
        'grant_type' => 'refresh_token',
        'client_id' => (string) $client->getKey(),
        'refresh_token' => $refreshToken,
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ]);
}

// --- Route -------------------------------------------------------

it('with OAuth off matches an unregistered /oauth/revoke on every method', function (string $method): void {
    config()->set('app.debug', false);
    $this->unwireProduct();
    $unregisteredResponse = $this->call($method, '/oauth/revoke', ['token' => 'x'], server: ['HTTP_ACCEPT' => 'application/json']);

    McpOAuthRoutes::register();

    $gatedResponse = $this->call($method, '/oauth/revoke', ['token' => 'x'], server: ['HTTP_ACCEPT' => 'application/json']);

    expect($gatedResponse->getStatusCode())->toBe(404)
        ->and($gatedResponse->headers->get('Allow'))->toBe($unregisteredResponse->headers->get('Allow'))
        ->and($gatedResponse->getContent())->toBe($unregisteredResponse->getContent());
})->with(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'QUERY']);

it('with OAuth off matches an unregistered /oauth/jwks on QUERY, which Laravel 13 routes', function (): void {
    config()->set('app.debug', false);
    $this->unwireProduct();
    $unregisteredResponse = $this->call('QUERY', '/oauth/jwks', server: ['HTTP_ACCEPT' => 'application/json']);

    McpOAuthRoutes::register();

    $gatedResponse = $this->call('QUERY', '/oauth/jwks', server: ['HTTP_ACCEPT' => 'application/json']);

    expect($gatedResponse->getStatusCode())->toBe(404)
        ->and($gatedResponse->getContent())->toBe($unregisteredResponse->getContent());
});

it('answers 405 with Allow: POST on other methods when OAuth is on', function (string $method): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    $this->call($method, '/oauth/revoke')
        ->assertStatus(405)
        ->assertHeader('Allow', 'POST');
})->with(['GET', 'HEAD', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

it('is named mcp-oauth.revoke, stateless and throttled with mcp-oauth-revoke', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $route = app('router')->getRoutes()->getByName('mcp-oauth.revoke');

    expect($route)->not->toBeNull()
        ->and($route->uri())->toBe('oauth/revoke')
        ->and($route->gatherMiddleware())->toContain('throttle:mcp-oauth-revoke')
        ->and($route->gatherMiddleware())->not->toContain('web');
});

// --- Refresh tokens: family and grant --------------------------

it('revokes a refresh token while the replica is missing its newly registered client', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    $this->withLaggingReadReplica(
        function (): array {
            $client = $this->createClient();

            return [(string) $client->getKey(), tokensFor($this, $client)['refresh_token']];
        },
        function (array $credentials): void {
            [$clientId, $refreshToken] = $credentials;

            postRevoke($this, ['client_id' => $clientId, 'token' => $refreshToken])->assertOk();
        },
    );

    expect(DB::table('oauth_access_tokens')->where('revoked', false)->exists())->toBeFalse()
        ->and(DB::table('oauth_refresh_tokens')->exists())->toBeFalse();
});

it('revokes a refresh token with its family and grant', function (int $rowsPerPage): void {
    app()->instance(KeysetPages::class, new KeysetPages($rowsPerPage));
    Event::fake([McpTokenRevokedEvent::class, McpRefreshTokenReusedEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);
    $rotated = refreshWith($this, $client, $tokens['refresh_token'])->assertOk();
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $tokens['user_id']);

    $response = postRevoke($this, ['token' => (string) $rotated->json('refresh_token'), 'client_id' => (string) $client->getKey()]);

    $response->assertOk()->assertHeader('Cache-Control', 'no-store, private');
    expect($response->getContent())->toBe('')
        ->and(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(0)
        ->and(DB::table('oauth_refresh_tokens')->count())->toBe(0)
        ->and($this->grantStore()->find($grant->id)?->isRevoked)->toBeTrue()
        ->and(GrantBindingsService::query()->where('grant_id', $grant->id)->value('revoked_at'))->not->toBeNull()
        ->and(collect($this->grantStore()->revocations)->last())->toMatchArray([
            'grantId' => $grant->id,
            'reason' => RevocationReasonEnum::Client,
        ]);

    Event::assertDispatched(McpTokenRevokedEvent::class, static fn (McpTokenRevokedEvent $event): bool => $event->clientId === (string) $client->getKey()
        && $event->userIdentifier === hash_hmac('sha256', 'mcp-oauth:access-token-subject:'.($tokens['user_id']), (string) config('app.key'))
        && $event->grantId === $grant->id
        && $event->tokenType === 'refresh_token'
        && $event->revokedTokenCount === 3);

    // Presented again, it is unknown: refused, never read as reuse.
    refreshWith($this, $client, (string) $rotated->json('refresh_token'))->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
    Event::assertNotDispatched(McpRefreshTokenReusedEvent::class);
    expect(collect($this->grantStore()->revocations)->pluck('reason'))->not->toContain(RevocationReasonEnum::Reuse);
})->with(['one page' => KeysetPages::ROWS_PER_PAGE, 'a page of one' => 1]);

it('revokes an unbound refresh token and its access token without changing the product grant', function (): void {
    Event::fake([McpTokenRevokedEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $tokens['user_id']);
    Passport::token()->newQuery()->update(['grant_binding_id' => null]);

    postRevoke($this, ['token' => $tokens['refresh_token'], 'client_id' => (string) $client->getKey()])->assertOk();

    expect($this->grantStore()->find($grant->id)?->isRevoked)->toBeFalse()
        ->and(Passport::token()->newQuery()->where('revoked', false)->count())->toBe(0)
        ->and(Passport::refreshToken()->newQuery()->exists())->toBeFalse();
    Event::assertDispatched(McpTokenRevokedEvent::class, static fn (McpTokenRevokedEvent $event): bool => $event->grantId === null);
});

// --- Access tokens: the token and its refresh tokens, not the grant ---------

it('revokes a remaining access token without attributing it to a previously revoked grant', function (): void {
    Event::fake([McpTokenRevokedEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $tokens['user_id']);
    $this->grantStore()->revoke($grant->id, null, RevocationReasonEnum::Client);

    postRevoke($this, ['token' => $tokens['access_token'], 'client_id' => (string) $client->getKey()])->assertOk();

    Event::assertDispatched(McpTokenRevokedEvent::class, static fn (McpTokenRevokedEvent $event): bool => $event->tokenType === 'access_token'
        && $event->grantId === null);
});

it('revokes an access token and its refresh token, but not the grant', function (): void {
    Event::fake([McpTokenRevokedEvent::class, McpRefreshTokenReusedEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $tokens['user_id']);

    postRevoke($this, ['token' => $tokens['access_token'], 'token_type_hint' => 'access_token', 'client_id' => (string) $client->getKey()])
        ->assertOk();

    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(0)
        ->and(DB::table('oauth_refresh_tokens')->count())->toBe(0)
        ->and($this->grantStore()->find($grant->id)?->isRevoked)->toBeFalse()
        ->and(GrantBindingsService::query()->where('grant_id', $grant->id)->value('revoked_at'))->toBeNull();

    Event::assertDispatched(McpTokenRevokedEvent::class, static fn (McpTokenRevokedEvent $event): bool => $event->tokenType === 'access_token'
        && $event->grantId === $grant->id
        && $event->revokedTokenCount === 2);

    // The refresh token issued with it is refused alone: no family, no reuse.
    refreshWith($this, $client, $tokens['refresh_token'])->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
    Event::assertNotDispatched(McpRefreshTokenReusedEvent::class);
    expect($this->grantStore()->find($grant->id)?->isRevoked)->toBeFalse()
        ->and($this->grantStore()->revocations)->toBe([]);
});

it('ignores the token_type_hint when it is wrong', function (string $hint): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);

    postRevoke($this, ['token' => $tokens['refresh_token'], 'token_type_hint' => $hint, 'client_id' => (string) $client->getKey()])
        ->assertOk();

    expect(DB::table('oauth_refresh_tokens')->count())->toBe(0);
})->with(['access_token', 'refresh_token', 'something_else']);

// --- Never an oracle (RFC 7009 §2.2) -----------------------------------------

it('answers 200 and changes nothing for an unknown, foreign or dead token', function (Closure $tokenOf): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $otherClient = $this->createClient();
    $tokens = tokensFor($this, $client);
    $token = $tokenOf($this, $client, $tokens);

    postRevoke($this, ['token' => $token, 'client_id' => (string) $otherClient->getKey()])
        ->assertOk();

    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(1)
        ->and(DB::table('oauth_refresh_tokens')->count())->toBe(1);
})->with([
    'garbage' => [static fn ($testCase, Client $client, array $tokens): string => 'not-a-token'],
    'another client\'s refresh token' => [static fn ($testCase, Client $client, array $tokens): string => $tokens['refresh_token']],
    'another client\'s access token' => [static fn ($testCase, Client $client, array $tokens): string => $tokens['access_token']],
    'a forged JWT' => [static fn ($testCase, Client $client, array $tokens): string => implode('.', [
        rtrim(strtr(base64_encode('{"alg":"RS256","typ":"JWT"}'), '+/', '-_'), '='),
        rtrim(strtr(base64_encode('{"jti":"x","aud":"y"}'), '+/', '-_'), '='),
        'c2lnbmF0dXJl',
    ])],
]);

// --- Client authentication (RFC 7009 §2.1, RFC 6749 §2.3) --------------------

it('identifies a public client by client_id, in the body or HTTP Basic', function (string $source): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);
    $parameters = ['token' => $tokens['refresh_token']];
    $headers = [];

    if ($source === 'body') {
        $parameters['client_id'] = (string) $client->getKey();
    } else {
        $headers['Authorization'] = 'Basic '.base64_encode($client->getKey().':');
    }

    postRevoke($this, $parameters, $headers)->assertOk();

    expect(DB::table('oauth_refresh_tokens')->count())->toBe(0);
})->with(['body', 'basic']);

it('requires the secret of a confidential client', function (array $credentials, int $status): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);
    // Confidential from now on; the exchange above ran as a public client.
    $client->forceFill(['secret' => Hash::make('s3cret')])->save();
    $parameters = ['token' => $tokens['refresh_token']];
    $headers = [];

    if (isset($credentials['basic'])) {
        $headers['Authorization'] = 'Basic '.base64_encode($client->getKey().':'.$credentials['basic']);
    } else {
        $parameters['client_id'] = (string) $client->getKey();
        $parameters['client_secret'] = $credentials['post'] ?? null;
    }

    postRevoke($this, array_filter($parameters, static fn (mixed $value): bool => $value !== null), $headers)->assertStatus($status);

    expect(DB::table('oauth_refresh_tokens')->count())->toBe($status === 200 ? 0 : 1);
})->with([
    'client_secret_basic' => [['basic' => 's3cret'], 200],
    'client_secret_post' => [['post' => 's3cret'], 200],
    'wrong secret' => [['post' => 'wrong'], 401],
    'no secret' => [[], 401],
]);

it('refuses an unknown, malformed or revoked client as invalid_client', function (string $clientCase): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient(isRevoked: $clientCase === 'revoked');
    $clientId = match ($clientCase) {
        'unknown' => '0195f0a0-0000-7000-8000-000000000000',
        'not a uuid' => 'not-a-uuid',
        default => (string) $client->getKey(),
    };

    postRevoke($this, ['token' => 'x', 'client_id' => $clientId])
        ->assertStatus(401)
        ->assertExactJson(REVOKE_INVALID_CLIENT_BODY);
})->with(['unknown', 'not a uuid', 'revoked']);

it('challenges a client that authenticated with HTTP Basic', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    postRevoke($this, ['token' => 'x'], ['Authorization' => 'Basic '.base64_encode('0195f0a0-0000-7000-8000-000000000000:')])
        ->assertStatus(401)
        ->assertHeader('WWW-Authenticate', 'Basic realm="OAuth"');
});

it('refuses a request without a client or a token as invalid_request', function (array $parameters): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();

    postRevoke($this, array_map(static fn (mixed $value): mixed => $value === 'CLIENT' ? (string) $client->getKey() : $value, $parameters))
        ->assertStatus(400)
        ->assertExactJson(REVOKE_INVALID_REQUEST_BODY);
})->with([
    'no token' => [['client_id' => 'CLIENT']],
    'repeated token' => [['client_id' => 'CLIENT', 'token' => ['a', 'b']]],
    'no client' => [['token' => 'x']],
    'repeated client' => [['client_id' => ['a', 'b'], 'token' => 'x']],
]);

// --- #16's client rules, and the cases mutation found untested ----------------

it('refuses HTTP Basic and body credentials together (RFC 6749 §2.3)', function (array $bodyCredentials): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);

    postRevoke($this, ['token' => $tokens['refresh_token'], ...array_map(
        static fn (string $value): string => $value === 'CLIENT' ? (string) $client->getKey() : $value,
        $bodyCredentials,
    )], ['Authorization' => 'Basic '.base64_encode($client->getKey().':')])
        ->assertStatus(400)
        ->assertExactJson(REVOKE_INVALID_REQUEST_BODY);

    expect(DB::table('oauth_refresh_tokens')->count())->toBe(1);
})->with([
    'client_id in the body' => [['client_id' => 'CLIENT']],
    'client_secret in the body' => [['client_secret' => 'anything']],
]);

it('refuses a Passport client the package did not register', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);
    OAuthClientMetadata::query()->where('client_id', $client->getKey())->delete();

    postRevoke($this, ['token' => $tokens['refresh_token'], 'client_id' => (string) $client->getKey()])
        ->assertStatus(401)
        ->assertExactJson(REVOKE_INVALID_CLIENT_BODY);

    expect(DB::table('oauth_refresh_tokens')->count())->toBe(1);
});

it('never revokes a newer consent when a token of an older one is revoked', function (): void {
    Event::fake([McpTokenRevokedEvent::class, McpRefreshTokenReusedEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $olderCode, 'user' => $user] = $this->obtainAuthorizationCode($client);
    $olderTokens = $this->withHeaders(['Accept' => 'application/json'])
        ->post('/oauth/token', $this->codeExchange($client, $olderCode))->assertOk();
    ['code' => $newerCode] = $this->obtainAuthorizationCode($client, $user);
    $this->withHeaders(['Accept' => 'application/json'])->post('/oauth/token', $this->codeExchange($client, $newerCode))->assertOk();
    $newerGrant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());

    postRevoke($this, ['token' => (string) $olderTokens->json('refresh_token'), 'client_id' => (string) $client->getKey()])->assertOk();

    expect($this->grantStore()->find($newerGrant->id)?->isRevoked)->toBeFalse()
        ->and(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(1);
    // The re-consent revoked that older refresh token, so it comes back as
    // reuse of the older family, as at the token endpoint; the newer consent stays.
    Event::assertDispatched(McpRefreshTokenReusedEvent::class, static fn (McpRefreshTokenReusedEvent $event): bool => $event->grantId !== $newerGrant->id);
    Event::assertNotDispatched(McpTokenRevokedEvent::class);
});

it('names no grant when the revoked token is bound to none that is active', function (): void {
    Event::fake([McpTokenRevokedEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $tokens['user_id']);
    $this->grantStore()->revoke($grant->id, $tokens['user_id'], RevocationReasonEnum::User);

    postRevoke($this, ['token' => $tokens['access_token'], 'client_id' => (string) $client->getKey()])->assertOk();

    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(0);
    Event::assertDispatched(McpTokenRevokedEvent::class, static fn (McpTokenRevokedEvent $event): bool => $event->grantId === null
        && $event->tokenType === 'access_token');
});

it('refuses an empty client_id or token even when empty strings reach the service', function (array $parameters): void {
    ConvertEmptyStringsToNull::skipWhen(static fn (): bool => true);

    try {
        $this->enableOAuth();
        McpOAuthRoutes::register();
        $client = $this->createClient();

        postRevoke($this, array_map(static fn (string $value): string => $value === 'CLIENT' ? (string) $client->getKey() : $value, $parameters))
            ->assertStatus(400)
            ->assertExactJson(REVOKE_INVALID_REQUEST_BODY);
    } finally {
        ConvertEmptyStringsToNull::flushState();
    }
})->with([
    'empty client_id' => [['client_id' => '', 'token' => 'x']],
    'empty token' => [['client_id' => 'CLIENT', 'token' => '']],
]);

it('treats a client stored with an empty secret as public', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);
    // Written directly: Passport's model would hash even an empty secret.
    DB::table('oauth_clients')->where('id', $client->getKey())->update(['secret' => '']);

    postRevoke($this, ['token' => $tokens['refresh_token'], 'client_id' => (string) $client->getKey()])->assertOk();

    expect(DB::table('oauth_refresh_tokens')->count())->toBe(0);
});

// --- Review of #20: a dead refresh token, as /oauth/token would treat it ------

/**
 * Re-encrypts a real refresh token with another expiry, as league would have
 * issued it earlier: league checks expiry against PHP's time().
 */
function expireRefreshToken(string $refreshToken): string
{
    $codec = new class(TokenEncryptionKeyService::resolve(app('encrypter')))
    {
        use CryptTrait;

        public function __construct(Key|string $encryptionKey)
        {
            $this->setEncryptionKey($encryptionKey);
        }

        public function reseal(string $encryptedToken): string
        {
            $payload = json_decode($this->decrypt($encryptedToken), true);
            $payload['expire_time'] = time() - 60;

            return $this->encrypt((string) json_encode($payload));
        }
    };

    return $codec->reseal($refreshToken);
}

it('treats a rotated refresh token as reuse, as the token endpoint does (B1)', function (): void {
    Event::fake([McpTokenRevokedEvent::class, McpRefreshTokenReusedEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);
    refreshWith($this, $client, $tokens['refresh_token'])->assertOk();
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $tokens['user_id']);

    postRevoke($this, ['token' => $tokens['refresh_token'], 'client_id' => (string) $client->getKey()])
        ->assertOk();

    // A theft signal, never the client's own revocation.
    expect(collect($this->grantStore()->revocations)->pluck('reason')->all())->toBe([RevocationReasonEnum::Reuse])
        ->and($this->grantStore()->find($grant->id)?->isRevoked)->toBeTrue()
        ->and(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(0);
    Event::assertDispatched(McpRefreshTokenReusedEvent::class);
    Event::assertNotDispatched(McpTokenRevokedEvent::class);
});

it('accepts revocation of a rotated refresh token whose access token was already purged', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);
    Passport::refreshToken()->newQuery()->update(['revoked' => true]);
    Passport::token()->newQuery()->delete();

    postRevoke($this, ['token' => $tokens['refresh_token'], 'client_id' => (string) $client->getKey()])->assertOk();

    expect(Passport::refreshToken()->newQuery()->where('revoked', true)->count())->toBe(1);
});

it('changes nothing for an expired or already revoked refresh token (RFC 7009 §2.2)', function (string $case): void {
    Event::fake([McpTokenRevokedEvent::class, McpRefreshTokenReusedEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);
    $token = $tokens['refresh_token'];

    if ($case === 'expired') {
        $token = expireRefreshToken($token);
    } else {
        // Revoked through this endpoint: its row is gone, the access token revoked.
        postRevoke($this, ['token' => $tokens['access_token'], 'client_id' => (string) $client->getKey()])->assertOk();
        Event::fake([McpTokenRevokedEvent::class, McpRefreshTokenReusedEvent::class]);
    }

    $liveAccessTokensBefore = DB::table('oauth_access_tokens')->where('revoked', false)->count();

    postRevoke($this, ['token' => $token, 'client_id' => (string) $client->getKey()])->assertOk();

    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe($liveAccessTokensBefore)
        ->and($this->grantStore()->revocations)->toBe([]);
    Event::assertNotDispatched(McpTokenRevokedEvent::class);
    Event::assertNotDispatched(McpRefreshTokenReusedEvent::class);
})->with(['expired', 'already revoked']);

it('accepts only the form-encoded body RFC 7009 defines', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);

    $this->postJson('/oauth/revoke', ['token' => $tokens['refresh_token'], 'client_id' => (string) $client->getKey()])
        ->assertStatus(400)
        ->assertExactJson(REVOKE_INVALID_REQUEST_BODY);

    expect(DB::table('oauth_refresh_tokens')->count())->toBe(1);
});

it('changes nothing for a refresh token whose access token was purged', function (): void {
    Event::fake([McpTokenRevokedEvent::class, McpRefreshTokenReusedEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = tokensFor($this, $client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $tokens['user_id']);
    // passport:purge removed the access token row; its refresh token row is still there.
    DB::table('oauth_access_tokens')->delete();

    postRevoke($this, ['token' => $tokens['refresh_token'], 'client_id' => (string) $client->getKey()])->assertOk();

    expect($this->grantStore()->find($grant->id)?->isRevoked)->toBeFalse()
        ->and($this->grantStore()->revocations)->toBe([])
        ->and(DB::table('oauth_refresh_tokens')->count())->toBe(1);
    Event::assertNotDispatched(McpTokenRevokedEvent::class);
    Event::assertNotDispatched(McpRefreshTokenReusedEvent::class);
});

it('requires refresh-specific fields in an authenticated token payload', function (): void {
    $this->enableOAuth();
    $action = app(RevokeTokenAction::class);
    $encrypt = new class
    {
        use CryptTrait;

        public function fixture(): string
        {
            $this->setEncryptionKey(TokenEncryptionKeyService::resolve(app(Encrypter::class)));

            return $this->encrypt('{"fixture":"no credentials"}');
        }
    };
    $parse = new ReflectionMethod($action, 'refreshTokenPayloadOf');

    expect($parse->invoke($action, $encrypt->fixture()))->toBeNull();

    $server = app(AuthorizationServer::class);
    $grants = new ReflectionProperty($server, 'enabledGrantTypes');
    $refreshGrant = $grants->getValue($server)['refresh_token'];
    $decrypt = new ReflectionMethod($refreshGrant, 'decrypt');

    expect(fn () => $decrypt->invoke($refreshGrant, $encrypt->fixture()))
        ->toThrow(OAuthServerException::class);
});
