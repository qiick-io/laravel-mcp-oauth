<?php

declare(strict_types=1);

use Defuse\Crypto\Crypto;
use Defuse\Crypto\Key;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Container\Container;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Http\Middleware\ConvertEmptyStringsToNull;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Bridge\RefreshTokenRepository;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository as PassportClientRepository;
use Laravel\Passport\Events\AccessTokenCreated;
use Laravel\Passport\Passport;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptTrait;
use Qiick\McpOAuth\Actions\BindAccessTokenAction;
use Qiick\McpOAuth\Actions\RevokeAuthCodeTokensAction;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpRefreshTokenReusedEvent;
use Qiick\McpOAuth\Exceptions\InvalidMcpOAuthConfigException;
use Qiick\McpOAuth\Internal\TokenEncryptionKeyService;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Models\OAuthAuthCodeExchange;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\HookedGrantStore;

uses(AuthorizeFlowTestCase::class);

/**
 * The one body every refusal of the same kind carries (RFC 6749 §5.2): no
 * `hint`, so a client cannot tell an expired code from a revoked one, a wrong
 * verifier from a code of another client, or reuse from a race.
 */
const INVALID_GRANT_BODY = [
    'error' => 'invalid_grant',
    'error_description' => 'The authorization code or refresh token is invalid, expired or revoked, does not match the redirect URI, or was issued to another client.',
];

const INVALID_CLIENT_BODY = [
    'error' => 'invalid_client',
    'error_description' => 'Client authentication failed.',
];

const INVALID_REQUEST_BODY = [
    'error' => 'invalid_request',
    'error_description' => 'The request is missing a required parameter, repeats a parameter or is otherwise malformed.',
];

const UNSUPPORTED_GRANT_TYPE_BODY = [
    'error' => 'unsupported_grant_type',
    'error_description' => 'Only the authorization_code and refresh_token grants are supported.',
];

const INVALID_TARGET_BODY = [
    'error' => 'invalid_target',
    'error_description' => 'The resource parameter is required and must name this MCP endpoint.',
];

beforeEach(function (): void {
    RateLimiter::clear('token');
});

/**
 * @param  array<string, mixed>  $parameters
 * @param  array<string, string>  $headers
 */
function postToken(AuthorizeFlowTestCase $testCase, array $parameters, array $headers = []): TestResponse
{
    // RFC 6749 §4.1.3: the token request is form-encoded.
    return $testCase->withHeaders(['Accept' => 'application/json', ...$headers])->post('/oauth/token', $parameters);
}

/**
 * Runs the whole browser flow and exchanges the code.
 *
 * @return array{access_token: string, refresh_token: string, user_id: string}
 */
function issueTokens(AuthorizeFlowTestCase $testCase, Client $client): array
{
    $authorization = $testCase->obtainAuthorizationCode($client);

    $response = postToken($testCase, $testCase->codeExchange($client, $authorization['code']))->assertOk();

    return [
        'access_token' => (string) $response->json('access_token'),
        'refresh_token' => (string) $response->json('refresh_token'),
        'user_id' => (string) $authorization['user']->getKey(),
    ];
}

/**
 * @return array<string, mixed>
 */
function refreshRequest(Client $client, string $refreshToken, array $overrides = []): array
{
    return array_filter(array_merge([
        'grant_type' => 'refresh_token',
        'client_id' => (string) $client->getKey(),
        'refresh_token' => $refreshToken,
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ], $overrides), static fn (mixed $value): bool => $value !== null);
}

it('rotates a just-issued refresh token while the replica is behind', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    $this->withLaggingReadReplica(
        function (): array {
            $client = $this->createClient();
            $issued = issueTokens($this, $client);

            return [$client, $issued, Passport::refreshToken()->newQuery()->sole()];
        },
        function (array $state): void {
            [$client, $issued, $original] = $state;
            expect(app(RefreshTokenRepository::class)->isRefreshTokenRevoked((string) $original->getKey()))->toBeFalse();
            postToken($this, refreshRequest($client, $issued['refresh_token']))
                ->assertOk()
                ->assertJsonStructure(['access_token', 'refresh_token']);
            expect(Passport::refreshToken()->newQuery()->useWritePdo()->findOrFail($original->getKey())->revoked)->toBeTrue();
        },
    );
});

// --- Off gate --------------------------------------------------

it('with OAuth off matches an unregistered /oauth/token on every method', function (string $method, string $accept): void {
    config()->set('app.debug', false);
    $this->unwireProduct();
    $server = ['HTTP_ACCEPT' => $accept];

    $unregisteredResponse = $this->call($method, '/oauth/token', ['grant_type' => 'authorization_code'], server: $server);

    McpOAuthRoutes::register();

    $gatedResponse = $this->call($method, '/oauth/token', ['grant_type' => 'authorization_code'], server: $server);

    expect($gatedResponse->getStatusCode())->toBe(404)
        ->and($gatedResponse->getStatusCode())->toBe($unregisteredResponse->getStatusCode())
        ->and($gatedResponse->headers->get('Allow'))->toBe($unregisteredResponse->headers->get('Allow'))
        ->and($gatedResponse->headers->has('Set-Cookie'))->toBe($unregisteredResponse->headers->has('Set-Cookie'));

    if ($method !== 'HEAD') {
        expect($gatedResponse->getContent())->toBe($unregisteredResponse->getContent());
    }
})->with(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'QUERY'])
    ->with(['application/json', 'text/html']);

it('answers 405 with Allow: POST on other methods when OAuth is on', function (string $method): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    $this->call($method, '/oauth/token')
        ->assertStatus(405)
        ->assertHeader('Allow', 'POST');
})->with(['GET', 'HEAD', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

it('answers a JSON 503 when Passport keys are missing', function (): void {
    $this->enableOAuth();
    config()->set('passport.private_key', '');
    config()->set('passport.public_key', '');
    $missingKeyDirectory = sys_get_temp_dir().'/mcp-oauth-token-no-keys-'.uniqid('', true);
    mkdir($missingKeyDirectory, 0700);
    Passport::loadKeysFrom($missingKeyDirectory);
    McpOAuthRoutes::register();
    $client = $this->createClient();

    postToken($this, $this->codeExchange($client, 'any-code'))
        ->assertStatus(503)
        ->assertJsonPath('error', 'temporarily_unavailable');
});

it('is named passport.token, stateless and throttled with mcp-oauth-token', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $route = app('router')->getRoutes()->getByName('passport.token');

    expect($route)->not->toBeNull()
        ->and($route->uri())->toBe('oauth/token')
        ->and($route->gatherMiddleware())->toContain('throttle:mcp-oauth-token')
        ->and($route->gatherMiddleware())->not->toContain('web');
});

it('throttles the token endpoint with mcp-oauth-token', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    RateLimiter::for('mcp-oauth-token', static fn (Request $request): Limit => Limit::perMinute(2)->by('token'));

    postToken($this, $this->codeExchange($client, 'garbage'))->assertStatus(400);
    postToken($this, $this->codeExchange($client, 'garbage'))->assertStatus(400);
    postToken($this, $this->codeExchange($client, 'garbage'))->assertStatus(429);
});

// --- Authorization code with PKCE ------

it('exchanges a code for a bound token pair that names the wire scope', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();

    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);

    $response = postToken($this, $this->codeExchange($client, $code))
        ->assertOk()
        ->assertJsonPath('token_type', 'Bearer')
        ->assertJsonPath('scope', 'mcp:use');

    expect($response->json('access_token'))->toBeString()->not->toBe('')
        ->and($response->json('refresh_token'))->toBeString()->not->toBe('')
        ->and($response->headers->get('Cache-Control'))->toContain('no-store');

    $grant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());
    $tokenRow = DB::table('oauth_access_tokens')->where('client_id', $client->getKey())->sole();

    expect($grant)->not->toBeNull()
        ->and($tokenRow->grant_binding_id)->toBe($grant->id)
        ->and($tokenRow->audience)->toBe(AuthorizeFlowTestCase::RESOURCE)
        ->and((bool) $tokenRow->revoked)->toBeFalse();
});

it('binds through the configured grant binding column', function (): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.grant_binding_column', 'grant_uuid');
    Schema::table('oauth_access_tokens', static function (Blueprint $table): void {
        $table->uuid('grant_uuid')->nullable();
    });
    McpOAuthRoutes::register();
    $client = $this->createClient();

    issueTokens($this, $client);

    $tokenRow = DB::table('oauth_access_tokens')->where('client_id', $client->getKey())->sole();

    expect($tokenRow->grant_uuid)->toBeString()
        ->and($tokenRow->grant_binding_id)->toBeNull();
});

it('refuses a grant binding column that is not a non-empty string', function (mixed $bindingColumn): void {
    $this->enableOAuth();
    $client = $this->createClient();
    $user = $this->createUser();
    $this->grantStore()->seed(new GrantRecordData(
        id: '0195f0a0-0000-7000-8000-00000000beef',
        clientId: (string) $client->getKey(),
        userIdentifier: (string) $user->getKey(),
        isRevoked: false,
        scopes: ['mcp:read'],
        authorizedAt: null,
        lastUsedAt: null,
    ));
    config()->set('mcp-oauth.grant_binding_column', $bindingColumn);

    expect(fn () => app(BindAccessTokenAction::class)->execute('any-token', (string) $user->getKey(), (string) $client->getKey()))
        ->toThrow(InvalidMcpOAuthConfigException::class, 'grant_binding_column');
})->with(['empty' => [''], 'not a string' => [['grant_binding_id']], 'missing' => [null]]);

it('refuses to mint a token when its grant was revoked before the exchange', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());
    $this->grantStore()->revoke($grant->id, null, RevocationReasonEnum::User);

    postToken($this, $this->codeExchange($client, $code))->assertStatus(400)->assertExactJson(INVALID_GRANT_BODY);

    expect(DB::table('oauth_access_tokens')->where('client_id', $client->getKey())->exists())->toBeFalse();
});

it('refuses a code exchange without the PKCE verifier', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);

    postToken($this, $this->codeExchange($client, $code, ['code_verifier' => null]))
        ->assertStatus(400)
        ->assertExactJson(INVALID_REQUEST_BODY);

    expect(DB::table('oauth_access_tokens')->count())->toBe(0);
});

// Expiry is league's check against PHP's time(), which travel() cannot move;
// it is an invalid_grant like these and goes through the same renderer.
it('answers every refused code with the same invalid_grant body', function (Closure $tamper): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);

    $parameters = $tamper($this, $client, $code);

    postToken($this, $parameters)
        ->assertStatus(400)
        ->assertExactJson(INVALID_GRANT_BODY);
})->with([
    'wrong verifier' => [static fn ($testCase, Client $client, string $code): array => $testCase->codeExchange($client, $code, ['code_verifier' => str_repeat('w', 43)])],
    'garbage code' => [static fn ($testCase, Client $client, string $code): array => $testCase->codeExchange($client, 'not-an-encrypted-code')],
    'other redirect_uri' => [static fn ($testCase, Client $client, string $code): array => $testCase->codeExchange($client, $code, ['redirect_uri' => 'https://app.example/other'])],
    'code of another client' => [static function ($testCase, Client $client, string $code): array {
        $otherClient = $testCase->createClient();

        return $testCase->codeExchange($otherClient, $code);
    }],
    'replayed code' => [static function ($testCase, Client $client, string $code): array {
        postToken($testCase, $testCase->codeExchange($client, $code))->assertOk();

        return $testCase->codeExchange($client, $code);
    }],
]);

// --- Grant types, resource and client (S16, S19, S37, S38) ----------------

it('accepts only the authorization code and refresh token grants', function (mixed $grantType): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();

    postToken($this, ['grant_type' => $grantType, 'client_id' => (string) $client->getKey(), 'scope' => 'mcp:use', 'resource' => AuthorizeFlowTestCase::RESOURCE])
        ->assertStatus(400)
        ->assertExactJson(UNSUPPORTED_GRANT_TYPE_BODY);
})->with([
    'client_credentials' => ['client_credentials'],
    'password' => ['password'],
    'device code' => ['urn:ietf:params:oauth:grant-type:device_code'],
    'personal access' => ['personal_access'],
    'implicit' => ['implicit'],
    'missing' => [null],
    'repeated' => [['authorization_code', 'refresh_token']],
]);

it('requires the resource to name this MCP endpoint on both grants', function (string $grantType, mixed $resource): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $parameters = $grantType === 'authorization_code'
        ? $this->codeExchange($client, 'any-code', ['resource' => $resource])
        : refreshRequest($client, 'any-refresh-token', ['resource' => $resource]);

    postToken($this, $parameters)
        ->assertStatus(400)
        ->assertExactJson(INVALID_TARGET_BODY);
})->with(['authorization_code', 'refresh_token'])
    ->with([
        'missing' => [null],
        'another server' => ['https://elsewhere.example/mcp'],
        'a prefix' => ['https://mcp-oauth.test/mc'],
        'a longer path' => ['https://mcp-oauth.test/mcp/extra'],
        'repeated' => [[AuthorizeFlowTestCase::RESOURCE, AuthorizeFlowTestCase::RESOURCE]],
    ]);

it('refuses unknown, malformed and revoked clients as invalid_client', function (string $clientCase): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient(isRevoked: $clientCase === 'revoked');
    $clientId = match ($clientCase) {
        'unknown' => '0195f0a0-0000-7000-8000-000000000000',
        'not a uuid' => 'not-a-uuid',
        default => (string) $client->getKey(),
    };
    DB::enableQueryLog();

    postToken($this, $this->codeExchange($client, 'any-code', ['client_id' => $clientId]))
        ->assertStatus(401)
        ->assertExactJson(INVALID_CLIENT_BODY);

    if ($clientCase === 'not a uuid') {
        $clientQueries = array_filter(DB::getQueryLog(), static fn (array $query): bool => str_contains($query['query'], 'oauth_clients'));

        expect($clientQueries)->toBe([]);
    }
})->with(['unknown', 'not a uuid', 'revoked']);

it('refuses a client whose redirect host was blocked, by body or HTTP Basic client_id', function (string $clientIdSource): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    OAuthBlockedRedirectHost::query()->create(['host' => 'app.example']);
    $parameters = $this->codeExchange($client, $code);
    $headers = [];

    if ($clientIdSource === 'basic') {
        unset($parameters['client_id']);
        $headers['Authorization'] = 'Basic '.base64_encode($client->getKey().':');
    }

    $response = postToken($this, $parameters, $headers)
        ->assertStatus(401)
        ->assertExactJson(INVALID_CLIENT_BODY);

    if ($clientIdSource === 'basic') {
        $response->assertHeader('WWW-Authenticate', 'Basic realm="OAuth"');
    }

    expect(DB::table('oauth_access_tokens')->count())->toBe(0);
})->with(['body', 'basic']);

it('exchanges a code for a client named only in HTTP Basic', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);

    postToken($this, $this->codeExchange($client, $code, ['client_id' => null]), ['Authorization' => 'Basic '.base64_encode($client->getKey().':')])
        ->assertOk()
        ->assertJsonPath('token_type', 'Bearer');
});

it('leaves a missing or repeated client_id to league as invalid_request', function (mixed $clientId): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();

    postToken($this, $this->codeExchange($client, 'any-code', ['client_id' => $clientId]))
        ->assertStatus(400)
        ->assertExactJson(INVALID_REQUEST_BODY);
})->with([
    'missing' => [null],
    'repeated' => [['0195f0a0-0000-7000-8000-000000000000', '0195f0a0-0000-7000-8000-000000000001']],
]);

it('refuses the password grant even when Passport has it enabled', function (): void {
    Passport::enablePasswordGrant();
    app()->forgetInstance(AuthorizationServer::class);

    try {
        $this->enableOAuth();
        McpOAuthRoutes::register();
        $client = $this->createClient();

        postToken($this, [
            'grant_type' => 'password',
            'client_id' => (string) $client->getKey(),
            'username' => 'someone@example.com',
            'password' => 'secret',
            'resource' => AuthorizeFlowTestCase::RESOURCE,
        ])
            ->assertStatus(400)
            ->assertExactJson(UNSUPPORTED_GRANT_TYPE_BODY);
    } finally {
        Passport::$passwordGrantEnabled = false;
    }
});

// --- Refresh tokens --------------------------------

it('uses a domain-separated Defuse key for authorization codes and refresh tokens', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    $appKey = Passport::tokenEncryptionKey(app('encrypter'));
    $key = TokenEncryptionKeyService::resolve(app('encrypter'));

    expect($key)->toBeInstanceOf(Key::class)
        ->and($key->getRawBytes())->toBe(hash_hkdf('sha256', $appKey, 32, 'qiick/laravel-mcp-oauth:token-encryption:v1'));

    $payload = Crypto::decrypt($code, $key);
    $stringStart = hrtime(true);
    Crypto::decryptWithPassword(Crypto::encryptWithPassword($payload, $appKey), $appKey);
    $stringElapsed = hrtime(true) - $stringStart;
    $keyStart = hrtime(true);
    $resealedCode = Crypto::encrypt($payload, $key);
    $resealedPayload = Crypto::decrypt($resealedCode, $key);
    $keyElapsed = hrtime(true) - $keyStart;
    expect($resealedPayload)->toBe($payload)
        ->and($keyElapsed)->toBeLessThan($stringElapsed);

    $issued = postToken($this, $this->codeExchange($client, $resealedCode))->assertOk();
    expect(Crypto::decrypt((string) $issued->json('refresh_token'), $key))->toContain('refresh_token_id');
    postToken($this, refreshRequest($client, (string) $issued->json('refresh_token')))->assertOk();
});

it('accepts a host string override and refuses its old credentials after switching to the default key', function (string $credential): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $legacyKey = Passport::tokenEncryptionKey(app('encrypter'));
    Passport::encryptTokensUsing(static fn (): string => $legacyKey);

    try {
        ['code' => $code] = $this->obtainAuthorizationCode($client);
        $request = $this->codeExchange($client, $code);

        if ($credential === 'refresh_token') {
            $issued = postToken($this, $request)->assertOk();
            $refreshToken = (string) $issued->json('refresh_token');
            expect(Crypto::decryptWithPassword($refreshToken, $legacyKey))->toContain('refresh_token_id');
            $request = refreshRequest($client, $refreshToken);
        } else {
            expect(Crypto::decryptWithPassword($code, $legacyKey))->toContain('auth_code_id');
        }
    } finally {
        Passport::encryptTokensUsing(null);
        app()->forgetInstance(AuthorizationServer::class);
        app('router')->getRoutes()->getByName('passport.token')?->flushController();
    }

    postToken($this, $request)->assertBadRequest()->assertExactJson(INVALID_GRANT_BODY);
})->with(['authorization_code', 'refresh_token']);

it('refuses a refresh token after APP_KEY rotation even when Laravel has the previous key', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = issueTokens($this, $client);
    $laravelCiphertext = app('encrypter')->encryptString('Laravel rotation control');

    config()->set('app.previous_keys', [config('app.key')]);
    config()->set('app.key', 'base64:'.base64_encode(random_bytes(32)));
    app()->forgetInstance('encrypter');
    app()->forgetInstance(AuthorizationServer::class);
    app('router')->getRoutes()->getByName('passport.token')?->flushController();

    expect(app('encrypter')->decryptString($laravelCiphertext))->toBe('Laravel rotation control');
    postToken($this, refreshRequest($client, $tokens['refresh_token']))
        ->assertBadRequest()
        ->assertExactJson(INVALID_GRANT_BODY);
});

it('rotates a refresh token into a new bound pair', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = issueTokens($this, $client);

    $response = postToken($this, refreshRequest($client, $tokens['refresh_token']))
        ->assertOk()
        ->assertJsonPath('scope', 'mcp:use');

    expect($response->json('refresh_token'))->not->toBe($tokens['refresh_token']);

    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $tokens['user_id']);
    $liveTokens = DB::table('oauth_access_tokens')->where('client_id', $client->getKey())->where('revoked', false)->get();

    expect($liveTokens)->toHaveCount(1)
        ->and($liveTokens->sole()->grant_binding_id)->toBe($grant->id)
        ->and($liveTokens->sole()->audience)->toBe(AuthorizeFlowTestCase::RESOURCE);
});

it('rotates the refresh token even when Passport is told not to revoke it after use', function (): void {
    $originalSetting = Passport::$revokeRefreshTokenAfterUse;
    Passport::$revokeRefreshTokenAfterUse = false;

    try {
        $this->enableOAuth();
        McpOAuthRoutes::register();
        $client = $this->createClient();
        $tokens = issueTokens($this, $client);
        $original = Passport::refreshToken()->newQuery()->sole();

        postToken($this, refreshRequest($client, $tokens['refresh_token']))->assertOk();

        // A public client must rotate (RFC 9700 §2.2.2), so reuse detection keeps working.
        expect($original->refresh()->revoked)->toBeTrue()
            ->and(Passport::token()->newQuery()->where('revoked', false)->whereNotNull('grant_binding_id')->count())->toBe(1);
    } finally {
        Passport::$revokeRefreshTokenAfterUse = $originalSetting;
    }
});

it('revokes the family and the grant when a used refresh token comes back', function (): void {
    Event::fake([McpRefreshTokenReusedEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = issueTokens($this, $client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $tokens['user_id']);
    $rotated = postToken($this, refreshRequest($client, $tokens['refresh_token']))->assertOk();

    postToken($this, refreshRequest($client, $tokens['refresh_token']))
        ->assertStatus(400)
        ->assertExactJson(INVALID_GRANT_BODY);

    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(0)
        ->and(DB::table('oauth_refresh_tokens')->where('revoked', false)->count())->toBe(0)
        ->and($this->grantStore()->find($grant->id)?->isRevoked)->toBeTrue();

    postToken($this, refreshRequest($client, (string) $rotated->json('refresh_token')))
        ->assertStatus(400)
        ->assertExactJson(INVALID_GRANT_BODY);

    Event::assertDispatched(McpRefreshTokenReusedEvent::class);
});

it('answers every refused refresh with the same invalid_grant body', function (Closure $tamper): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = issueTokens($this, $client);

    postToken($this, $tamper($this, $client, $tokens))
        ->assertStatus(400)
        ->assertExactJson(INVALID_GRANT_BODY);
})->with([
    'garbage refresh token' => [static fn ($testCase, Client $client, array $tokens): array => refreshRequest($client, 'not-an-encrypted-token')],
    'refresh token of another client' => [static function ($testCase, Client $client, array $tokens): array {
        return refreshRequest($testCase->createClient(), $tokens['refresh_token']);
    }],
    'grant revoked by the user' => [static function ($testCase, Client $client, array $tokens): array {
        $grant = $testCase->grantStore()->activeFor((string) $client->getKey(), $tokens['user_id']);
        $testCase->grantStore()->revoke($grant->id, $tokens['user_id'], RevocationReasonEnum::User);

        return refreshRequest($client, $tokens['refresh_token']);
    }],
]);

// --- One-shot codes and code reuse (RFC 6749 §4.1.2, RFC 9700 §4.5) --------

/**
 * Re-encrypts a real code with another expiry, as league would have issued it
 * earlier: league checks expiry against PHP's time(), which travel() cannot move.
 */
function expireAuthorizationCode(string $code, array $payloadOverrides = []): string
{
    $codec = new class(TokenEncryptionKeyService::resolve(app('encrypter')))
    {
        use CryptTrait;

        public function __construct(Key|string $encryptionKey)
        {
            $this->setEncryptionKey($encryptionKey);
        }

        public function reseal(string $encryptedCode, array $overrides): string
        {
            $payload = json_decode($this->decrypt($encryptedCode), true);
            $payload = array_merge($payload, ['expire_time' => time() - 60], $overrides);

            return $this->encrypt((string) json_encode($payload));
        }
    };

    return $codec->reseal($code, $payloadOverrides);
}

it('burns the code on a failed exchange, so the right verifier cannot follow', function (array $failedAttempt): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);

    postToken($this, $this->codeExchange($client, $code, $failedAttempt))->assertStatus(400);

    postToken($this, $this->codeExchange($client, $code))
        ->assertStatus(400)
        ->assertExactJson(INVALID_GRANT_BODY);

    expect(DB::table('oauth_access_tokens')->count())->toBe(0);
})->with([
    'wrong verifier' => [['code_verifier' => str_repeat('w', 43)]],
    'missing verifier' => [['code_verifier' => null]],
    'other redirect_uri' => [['redirect_uri' => 'https://app.example/other']],
]);

it('revokes every token issued with a code when the code comes back', function (): void {
    Log::spy();
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    $firstPair = postToken($this, $this->codeExchange($client, $code))->assertOk();
    postToken($this, refreshRequest($client, (string) $firstPair->json('refresh_token')))->assertOk();
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());

    postToken($this, $this->codeExchange($client, $code))
        ->assertStatus(400)
        ->assertExactJson(INVALID_GRANT_BODY);

    expect(DB::table('oauth_access_tokens')->count())->toBe(2)
        ->and(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(0)
        ->and(DB::table('oauth_refresh_tokens')->where('revoked', false)->count())->toBe(0)
        ->and($this->grantStore()->find($grant->id)?->isRevoked)->toBeTrue()
        ->and(collect($this->grantStore()->revocations)->last())->toMatchArray([
            'grantId' => $grant->id,
            'reason' => RevocationReasonEnum::Reuse,
        ]);

    // Ids only: the code and the tokens never reach the log.
    Log::shouldHaveReceived('warning')->once()->with(
        'MCP OAuth authorization code presented again: its tokens and grant are revoked.',
        ['client_id' => (string) $client->getKey(), 'grant_id' => $grant->id],
    );
});

it('revokes the tokens of a code replayed after it expired', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    postToken($this, $this->codeExchange($client, $code))->assertOk();

    // The exchange stays attributable after Passport drops the spent code.
    expect(DB::table('oauth_auth_code_exchanges')->value('user_identifier'))->toBe((string) $user->getKey());

    postToken($this, $this->codeExchange($client, expireAuthorizationCode($code)))
        ->assertStatus(400)
        ->assertExactJson(INVALID_GRANT_BODY);

    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(0)
        ->and(DB::table('oauth_refresh_tokens')->where('revoked', false)->count())->toBe(0);
});

it('leaves an expired code that was never exchanged, and its user, alone', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $firstCode, 'user' => $user] = $this->obtainAuthorizationCode($client);
    ['code' => $secondCode] = $this->obtainAuthorizationCode($client, $user);
    postToken($this, $this->codeExchange($client, $secondCode))->assertOk();

    postToken($this, $this->codeExchange($client, expireAuthorizationCode($firstCode)))
        ->assertStatus(400)
        ->assertExactJson(INVALID_GRANT_BODY);

    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(1)
        ->and($this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey()))->not->toBeNull();
});

it('does not revoke a newer consent when an older code comes back', function (bool $isOlderCodeExchanged): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $olderCode, 'user' => $user] = $this->obtainAuthorizationCode($client);

    if ($isOlderCodeExchanged) {
        postToken($this, $this->codeExchange($client, $olderCode))->assertOk();
    }

    ['code' => $newerCode] = $this->obtainAuthorizationCode($client, $user);
    postToken($this, $this->codeExchange($client, $newerCode))->assertOk();
    $newerGrant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());

    postToken($this, $this->codeExchange($client, $olderCode))
        ->assertStatus(400)
        ->assertExactJson(INVALID_GRANT_BODY);

    expect($this->grantStore()->find($newerGrant->id)?->isRevoked)->toBeFalse()
        ->and(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(1)
        ->and(DB::table('oauth_refresh_tokens')->where('revoked', false)->count())->toBe(1);
})->with(['older code exchanged' => [true], 'older code never exchanged' => [false]]);

it('ignores an expired code whose payload names no string code id', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    postToken($this, $this->codeExchange($client, $code))->assertOk();

    postToken($this, $this->codeExchange($client, expireAuthorizationCode($code, ['auth_code_id' => 42])))
        ->assertStatus(400)
        ->assertExactJson(INVALID_GRANT_BODY);

    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(1);
});

// --- Review of #16: order, recorded grant, listener scope, client auth ------

/**
 * Puts a HookedGrantStore around the current FakeGrantStore and rebuilds the
 * AuthorizationServer, whose repositories hold the store they were built with.
 */
function hookGrantStore(AuthorizeFlowTestCase $testCase): HookedGrantStore
{
    $hookedGrantStore = new HookedGrantStore($testCase->grantStore());
    app()->instance(GrantStoreContract::class, $hookedGrantStore);
    app()->forgetInstance(AuthorizationServer::class);
    // The route keeps its controller, and with it the server, across requests.
    app('router')->getRoutes()->getByName('passport.token')?->flushController();

    return $hookedGrantStore;
}

it('revokes the grant before retiring the binding and its tokens when a code comes back', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    postToken($this, $this->codeExchange($client, $code))->assertOk();
    $hookedGrantStore = hookGrantStore($this);
    $liveTokensWhenGrantRevoked = null;
    $bindingWhenGrantRevoked = null;
    $hookedGrantStore->beforeRevoke = static function () use (&$liveTokensWhenGrantRevoked, &$bindingWhenGrantRevoked): void {
        $liveTokensWhenGrantRevoked = DB::table('oauth_access_tokens')->where('revoked', false)->count();
        $bindingWhenGrantRevoked = GrantBindingsService::query()->sole(['revoked_at']);
    };

    postToken($this, $this->codeExchange($client, $code))->assertStatus(400);

    // A race winner still binding its token sees a revoked grant and revokes it.
    expect($liveTokensWhenGrantRevoked)->toBe(1)
        ->and($bindingWhenGrantRevoked?->revoked_at)->toBeNull()
        ->and(GrantBindingsService::query()->value('revoked_at'))->not->toBeNull()
        ->and(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(0);
});

it('keeps the approved grant when new consent lands during code consumption', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    $consumedGrant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());
    $hookedGrantStore = hookGrantStore($this);
    // A new consent lands between the code's consumption and its token.
    $hookedGrantStore->afterNextFind = function () use ($consumedGrant): void {
        $this->grantStore()->revoke($consumedGrant->id, $consumedGrant->userIdentifier, RevocationReasonEnum::Reconsent);
        $this->grantStore()->seed(new GrantRecordData(
            id: '0195f0a0-0000-7000-8000-0000000000b2',
            clientId: $consumedGrant->clientId,
            userIdentifier: $consumedGrant->userIdentifier,
            isRevoked: false,
            scopes: ['mcp:read'],
            authorizedAt: null,
            lastUsedAt: null,
        ));
    };

    postToken($this, $this->codeExchange($client, $code))->assertOk();

    $tokenRow = DB::table('oauth_access_tokens')->where('client_id', $client->getKey())->sole();

    expect($tokenRow->grant_binding_id)->not->toBe('0195f0a0-0000-7000-8000-0000000000b2')
        ->and((bool) $tokenRow->revoked)->toBeTrue();
});

it('does not revoke again a grant that is already revoked when its code comes back', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    postToken($this, $this->codeExchange($client, $code))->assertOk();
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());
    $this->grantStore()->revoke($grant->id, (string) $user->getKey(), RevocationReasonEnum::User);

    postToken($this, $this->codeExchange($client, $code))->assertStatus(400);

    expect(collect($this->grantStore()->revocations)->pluck('reason')->all())->toBe([RevocationReasonEnum::User])
        ->and(Passport::token()->newQuery()->where('revoked', false)->count())->toBe(1);
});

it('finishes revoking credentials when the grant store already committed the code reuse', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    postToken($this, $this->codeExchange($client, $code))->assertOk();
    $grantStore = $this->grantStore();
    $grant = $grantStore->activeFor((string) $client->getKey(), (string) $user->getKey());
    $grantStore->revoke($grant->id, null, RevocationReasonEnum::Reuse);

    postToken($this, $this->codeExchange($client, $code))->assertStatus(400);

    expect(collect($grantStore->revocations)->pluck('reason')->all())->toBe([RevocationReasonEnum::Reuse])
        ->and(Passport::token()->newQuery()->where('revoked', false)->count())->toBe(0)
        ->and(GrantBindingsService::query()->value('revoked_at'))->not->toBeNull();
});

it('leaves credentials to their existing cleanup when the product removes the grant before the code reuse wins the lock', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    postToken($this, $this->codeExchange($client, $code))->assertOk();
    $authCodeId = OAuthAuthCodeExchange::query()->sole()->auth_code_id;
    $hookedGrantStore = hookGrantStore($this);
    $hookedGrantStore->afterNextFind = static function () use ($hookedGrantStore): void {
        $hookedGrantStore->isGrantGone = true;
    };

    app(RevokeAuthCodeTokensAction::class)->execute($authCodeId);

    expect($hookedGrantStore->isGrantGone)->toBeTrue()
        ->and($this->grantStore()->revocations)->toBeEmpty()
        ->and(Passport::token()->newQuery()->where('revoked', false)->count())->toBe(1);
});

it('returns a persisted token from Passport\'s personal access factory while MCP OAuth is on', function (): void {
    $this->enableOAuth();
    $client = app(PassportClientRepository::class)->createPersonalAccessGrantClient('Product CLI', 'users');

    $result = $this->createUser()->createToken('cli');

    expect($result->getToken())->not->toBeNull()
        ->and($result->getToken()?->client_id)->toBe($client->getKey());
});

it('binds only tokens of MCP clients and leaves the product\'s own tokens alone', function (): void {
    $this->enableOAuth();
    $personalAccessClient = $this->createClient();
    $personalAccessClient->forceFill(['grant_types' => ['personal_access']])->save();
    OAuthClientMetadata::query()->where('client_id', $personalAccessClient->getKey())->delete();
    $user = $this->createUser();
    DB::table('oauth_access_tokens')->insert([
        'id' => 'personal-token', 'user_id' => $user->getKey(), 'client_id' => $personalAccessClient->getKey(),
        'name' => 'cli', 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addDay(),
    ]);

    event(new AccessTokenCreated('personal-token', (string) $user->getKey(), (string) $personalAccessClient->getKey()));

    $tokenRow = DB::table('oauth_access_tokens')->where('id', 'personal-token')->sole();

    expect((bool) $tokenRow->revoked)->toBeFalse()
        ->and($tokenRow->grant_binding_id)->toBeNull()
        ->and($tokenRow->audience)->toBeNull();
});

it('leaves token creation alone while OAuth is off, even without adapters', function (): void {
    $this->unwireProduct();
    app()->offsetUnset(GrantStoreContract::class);

    expect(fn () => event(new AccessTokenCreated('any-token', '1', '0195f0a0-0000-7000-8000-000000000000')))
        ->not->toThrow(Exception::class);
});

it('refuses a client that uses HTTP Basic and the body together', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $otherClient = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);

    postToken($this, $this->codeExchange($client, $code), ['Authorization' => 'Basic '.base64_encode($otherClient->getKey().':')])
        ->assertStatus(400)
        ->assertExactJson(INVALID_REQUEST_BODY);

    expect(DB::table('oauth_access_tokens')->count())->toBe(0);
});

it('refuses a client_secret in the body beside HTTP Basic', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);

    postToken($this, $this->codeExchange($client, $code, ['client_id' => null, 'client_secret' => 'anything']), ['Authorization' => 'Basic '.base64_encode($client->getKey().':')])
        ->assertStatus(400)
        ->assertExactJson(INVALID_REQUEST_BODY);
});

it('leaves an empty client_id to league when empty strings reach the middleware', function (): void {
    ConvertEmptyStringsToNull::skipWhen(static fn (): bool => true);

    try {
        $this->enableOAuth();
        McpOAuthRoutes::register();
        $client = $this->createClient();

        postToken($this, $this->codeExchange($client, 'any-code', ['client_id' => '']))
            ->assertStatus(400)
            ->assertExactJson(INVALID_REQUEST_BODY);
    } finally {
        ConvertEmptyStringsToNull::flushState();
    }
});

it('challenges with the scheme the client used, as league does', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();

    postToken($this, $this->codeExchange($client, 'any-code', ['client_id' => 'not-a-uuid']), ['Authorization' => 'Bearer something'])
        ->assertStatus(401)
        ->assertHeader('WWW-Authenticate', 'Bearer realm="OAuth"');
});

// --- The refresh race winner for registered clients ---------------------

it('revokes the race winner\'s token whichever side of its binding the replay lands', function (string $replayMoment): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    $hookedGrantStore = hookGrantStore($this);
    // The loser's replay, run inside the winner's request where the race puts it.
    $replay = static function () use ($client): void {
        $codeId = (string) DB::table('oauth_auth_codes')->where('client_id', $client->getKey())->value('id');
        app(RevokeAuthCodeTokensAction::class)->execute($codeId);
    };

    // Let the code exchange check its original grant before the token's binding reads it.
    $hookedGrantStore->afterNextFind = static function () use ($hookedGrantStore, $replayMoment, $replay): void {
        if ($replayMoment === 'after the winner reads its grant') {
            $hookedGrantStore->afterNextFind = $replay;
        } else {
            $hookedGrantStore->beforeNextFind = $replay;
        }
    };

    postToken($this, $this->codeExchange($client, $code))->assertOk();

    expect(DB::table('oauth_access_tokens')->where('client_id', $client->getKey())->where('revoked', false)->count())->toBe(0)
        ->and(collect($this->grantStore()->revocations)->pluck('reason')->all())->toContain(RevocationReasonEnum::Reuse);
})->with(['after the winner reads its grant', 'before the winner reads its grant']);

it('leaves alone the tokens of a client the package did not register', function (string $clientKind): void {
    $this->enableOAuth();
    $user = $this->createUser();
    // An authorization_code client with no oauth_client_metadata row: the
    // product's own app, or a personal access client migrated from Passport 12.
    $productClient = new Client;
    $productClient->forceFill([
        'id' => (string) Str::uuid7(),
        'name' => $clientKind,
        'secret' => null,
        'redirect_uris' => ['https://app.example/own'],
        'grant_types' => $clientKind === 'product app'
            ? ['authorization_code', 'refresh_token']
            : ['authorization_code', 'implicit', 'personal_access', 'refresh_token'],
        'revoked' => false,
    ])->save();
    DB::table('oauth_access_tokens')->insert([
        'id' => 'product-token', 'user_id' => $user->getKey(), 'client_id' => $productClient->getKey(),
        'name' => 'cli', 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addDay(),
    ]);

    event(new AccessTokenCreated('product-token', (string) $user->getKey(), (string) $productClient->getKey()));

    $tokenRow = DB::table('oauth_access_tokens')->where('id', 'product-token')->sole();

    expect((bool) $tokenRow->revoked)->toBeFalse()
        ->and($tokenRow->grant_binding_id)->toBeNull();
})->with(['product app', 'migrated personal access client']);

it('revokes a token whose grant disappears while it is being bound', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    $hookedGrantStore = hookGrantStore($this);
    // The product deletes the grant right after the winner first reads it.
    $hookedGrantStore->afterNextFind = static function () use ($hookedGrantStore): void {
        $hookedGrantStore->isGrantGone = true;
    };

    postToken($this, $this->codeExchange($client, $code))->assertOk();

    expect(DB::table('oauth_access_tokens')->where('client_id', $client->getKey())->where('revoked', false)->count())->toBe(0);
});

it('revokes an already bound token when the grant or witness retires during minting', function (bool $hasLostGrant): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    $store = hookGrantStore($this);

    // Let the code lookup and first binding read succeed. Change the current
    // state while the listener rechecks its new token, without revoking it externally.
    $store->afterNextFind = static function () use ($store, $hasLostGrant): void {
        $store->afterNextFind = static function () use ($store, $hasLostGrant): void {
            $store->beforeNextFind = static function () use ($store, $hasLostGrant): void {
                if ($hasLostGrant) {
                    $store->isGrantGone = true;

                    return;
                }

                GrantBindingsService::retire(GrantBindingsService::query());
            };
        };
    };

    postToken($this, $this->codeExchange($client, $code))->assertOk();

    $token = Passport::token()->newQuery()->sole();
    expect($token->getAttribute('grant_binding_id'))->not->toBeNull()
        ->and($token->getAttribute('revoked'))->toBeTrue();
})->with(['grant disappeared' => true, 'binding retired' => false]);

// --- Only registered clients reach the endpoints -----

it('refuses a code exchange for a client the package did not register (probes A, B)', function (bool $isGrantRevokedFirst): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    OAuthClientMetadata::query()->where('client_id', $client->getKey())->delete();

    if ($isGrantRevokedFirst) {
        $grant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());
        $this->grantStore()->revoke($grant->id, null, RevocationReasonEnum::User);
    }

    postToken($this, $this->codeExchange($client, $code))
        ->assertStatus(401)
        ->assertExactJson(INVALID_CLIENT_BODY);

    // No token is minted that nothing would bind, revoke on replay or scope to /mcp.
    expect(DB::table('oauth_access_tokens')->count())->toBe(0);
})->with(['code replayed later' => [false], 'grant revoked before the exchange' => [true]]);

it('refuses a refresh for a client the package did not register (probe H)', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $tokens = issueTokens($this, $client);
    OAuthClientMetadata::query()->where('client_id', $client->getKey())->delete();

    postToken($this, refreshRequest($client, $tokens['refresh_token']))
        ->assertStatus(401)
        ->assertExactJson(INVALID_CLIENT_BODY);
});

it('refuses the refresh token of a winner whose code was replayed after it bound its token (N1)', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    $hookedGrantStore = hookGrantStore($this);
    $replay = static function () use ($client): void {
        $codeId = (string) DB::table('oauth_auth_codes')->where('client_id', $client->getKey())->value('id');
        app(RevokeAuthCodeTokensAction::class)->execute($codeId);
    };
    // The replay lands after both binding reads, following the initial code lookup.
    $hookedGrantStore->afterNextFind = static function () use ($hookedGrantStore, $replay): void {
        $hookedGrantStore->afterNextFind = static function () use ($hookedGrantStore, $replay): void {
            $hookedGrantStore->afterNextFind = $replay;
        };
    };

    $winner = postToken($this, $this->codeExchange($client, $code))->assertOk();

    postToken($this, refreshRequest($client, (string) $winner->json('refresh_token')))
        ->assertStatus(400)
        ->assertExactJson(INVALID_GRANT_BODY);

    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(0);
});

it('refuses a revoked grant at code exchange even if new consent lands (N3)', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());
    $this->grantStore()->revoke($grant->id, null, RevocationReasonEnum::User);
    $hookedGrantStore = hookGrantStore($this);
    // A new consent lands while the code verifies the revoked original grant.
    $hookedGrantStore->afterNextFind = function () use ($grant): void {
        $this->grantStore()->seed(new GrantRecordData(
            id: '0195f0a0-0000-7000-8000-0000000000c3',
            clientId: $grant->clientId,
            userIdentifier: $grant->userIdentifier,
            isRevoked: false,
            scopes: ['mcp:read'],
            authorizedAt: null,
            lastUsedAt: null,
        ));
    };

    postToken($this, $this->codeExchange($client, $code))->assertStatus(400)->assertExactJson(INVALID_GRANT_BODY);

    expect(DB::table('oauth_access_tokens')->where('client_id', $client->getKey())->exists())->toBeFalse();
});

it('binds exchange and two successive refreshes across worker request containers', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    $boot = $this->app;
    $parameters = $this->codeExchange($client, $code);

    for ($requestNumber = 0; $requestNumber < 3; $requestNumber++) {
        $sandbox = clone $boot;
        $sandbox->forgetScopedInstances();
        $sandbox->instance('app', $sandbox);
        $this->app = $sandbox;
        Container::setInstance($sandbox);

        try {
            $response = postToken($this, $parameters)->assertOk();
            $parameters = refreshRequest($client, (string) $response->json('refresh_token'));
            expect(DB::table('oauth_access_tokens')->where('revoked', false)->whereNotNull('grant_binding_id')->count())->toBe(1);
        } finally {
            $this->app = $boot;
            Container::setInstance($boot);
        }
    }
});

it('does not leave an access or refresh token when the binding is erased before issuance', function (bool $isRefresh): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    $parameters = $this->codeExchange($client, $code);

    if ($isRefresh) {
        $issued = postToken($this, $parameters)->assertOk();
        $parameters = refreshRequest($client, (string) $issued->json('refresh_token'));
    }

    $erase = static function (): void {
        GrantBindingsService::query()->delete();
        Passport::refreshToken()->newQuery()->delete();
        Passport::token()->newQuery()->delete();
    };

    if ($isRefresh) {
        // A refresh holds the binding while it writes, so an erasure can only commit
        // between the check of the ceiling, the last of the validation, and that lock.
        DB::listen(static function (QueryExecuted $query) use ($erase): void {
            if ($query->connection->transactionLevel() === 0 && str_contains($query->sql, 'resource_grants')) {
                $erase();
            }
        });
    } else {
        // This is the data-store state after erasure, immediately before Passport writes.
        Passport::token()::creating($erase);
    }

    postToken($this, $parameters)->assertStatus(400)->assertExactJson(INVALID_GRANT_BODY);
    expect(Passport::token()->newQuery()->count())->toBe(0)
        ->and(Passport::refreshToken()->newQuery()->count())->toBe(0);
})->with([false, true]);

it('holds the grant binding lock while writing the new access token', function (bool $isRefresh): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    $parameters = $this->codeExchange($client, $code);

    if ($isRefresh) {
        $issued = postToken($this, $parameters)->assertOk();
        $parameters = refreshRequest($client, (string) $issued->json('refresh_token'));
    }

    $grantId = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey())->id;
    $driver = DB::connection()->getDriverName();
    config()->set('database.connections.binding_peer', DB::connection()->getConfig());
    $peer = DB::connection('binding_peer');
    $wasBoundInTransaction = false;
    $bindingQueries = [];
    DB::listen(static function (QueryExecuted $query) use ($grantId, $driver, $peer, &$wasBoundInTransaction, &$bindingQueries): void {
        $sql = str_replace(['`', '"'], '', strtolower($query->sql));

        if ($query->connection->transactionLevel() > 0) {
            if ($sql === 'update oauth_grant_bindings set grant_id = grant_id where 1 = 0') {
                $bindingQueries[] = 'reserve SQLite writer';
            }

            if (str_starts_with($sql, 'select grant_id from oauth_grant_bindings')) {
                $bindingQueries[] = 'read binding';
            }
        }

        if (! str_starts_with($sql, 'update oauth_access_tokens set grant_binding_id')) {
            return;
        }

        $wasBoundInTransaction = $query->connection->transactionLevel() > 0;

        if ($driver === 'sqlite' || ! $wasBoundInTransaction) {
            return;
        }

        $peer->beginTransaction();

        try {
            $peer->table('oauth_grant_bindings')->where('grant_id', $grantId)->lock('for update nowait')->first();
            test()->fail('Erasure acquired the binding lock while the new token was being bound.');
        } catch (QueryException $exception) {
            $expectedSqlState = match (true) {
                $driver === 'pgsql' => '55P03',
                $peer instanceof MySqlConnection && $peer->isMaria() => 1205,
                default => 3572,
            };
            expect($driver === 'pgsql' ? $exception->errorInfo[0] : $exception->errorInfo[1])->toBe($expectedSqlState);
        } finally {
            $peer->rollBack();
        }
    });

    try {
        postToken($this, $parameters)->assertOk();
        expect($wasBoundInTransaction)->toBeTrue();
        $lockQueries = $driver === 'sqlite' ? ['reserve SQLite writer', 'read binding'] : ['read binding'];
        // A refresh takes the lock before its first write, and binding the token takes it again.
        expect($bindingQueries)->toBe($isRefresh ? [...$lockQueries, ...$lockQueries] : $lockQueries);
    } finally {
        DB::purge('binding_peer');
    }
})->with(['code exchange' => false, 'refresh' => true]);
