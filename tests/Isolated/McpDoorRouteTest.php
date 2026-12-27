<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use GuzzleHttp\Psr7\ServerRequest;
use Illuminate\Database\Connection;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\QueryException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Bridge\AccessToken;
use Laravel\Passport\Bridge\Client as BridgeClient;
use Laravel\Passport\Bridge\Scope;
use Laravel\Passport\Client;
use Laravel\Passport\Events\AccessTokenCreated;
use Laravel\Passport\Passport;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\ResourceServer;
use PDOException;
use Qiick\McpOAuth\AccessTokenAuthenticator;
use Qiick\McpOAuth\Bridge\McpOAuthAccessToken;
use Qiick\McpOAuth\Bridge\McpResourceServer;
use Qiick\McpOAuth\Bridge\ResourceAccessTokenRepository;
use Qiick\McpOAuth\Contracts\AdminSwitchContract;
use Qiick\McpOAuth\Contracts\ApiKeyAuthenticatorContract;
use Qiick\McpOAuth\Contracts\GrantAuthorizerContract;
use Qiick\McpOAuth\Contracts\McpCredentialBinderContract;
use Qiick\McpOAuth\Data\AccessTokenClaimsData;
use Qiick\McpOAuth\Data\AuthorizationDecisionData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Http\Middleware\McpBearerAuthenticationMiddleware;
use Qiick\McpOAuth\Http\Middleware\McpChallengeMiddleware;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Testing\FakeApiKeyAuthenticator;
use Qiick\McpOAuth\Testing\FakeGrantAuthorizer;
use Qiick\McpOAuth\Testing\FakeMcpCredentialBinder;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;

uses(AuthorizeFlowTestCase::class);

/**
 * The `/mcp` Bearer door and the use-time checks on an OAuth
 * token, behind the package's RFC 6750 challenge.
 */
const RESOURCE_METADATA_URL = 'https://mcp-oauth.test/.well-known/oauth-protected-resource/mcp';

const OFF_CHALLENGE = 'Bearer realm="mcp", error="invalid_token"';

beforeEach(function (): void {
    RateLimiter::clear('mcp-auth-failures:v1:127.0.0.1');
});

/**
 * The product's `/mcp` route: the package's challenge outside, the door inside.
 */
function registerMcpRoute(): void
{
    Route::post('mcp', static fn (Request $request) => response()->json([
        'credential' => get_debug_type($request->attributes->get('mcp_credential')),
    ]))->middleware([McpChallengeMiddleware::class, McpBearerAuthenticationMiddleware::class]);
}

function callMcp(AuthorizeFlowTestCase $testCase, ?string $bearer): TestResponse
{
    $headers = ['Accept' => 'application/json'];

    if ($bearer !== null) {
        $headers['Authorization'] = 'Bearer '.$bearer;
    }

    return $testCase->withHeaders($headers)->post('/mcp', ['jsonrpc' => '2.0', 'method' => 'tools/list', 'id' => 1]);
}

/**
 * A real token through consent and the token endpoint.
 *
 * @return array{access_token: string, grant: GrantRecordData, client: Client}
 */
function mcpAccessToken(AuthorizeFlowTestCase $testCase): array
{
    $client = $testCase->createClient();
    ['code' => $code, 'user' => $user] = $testCase->obtainAuthorizationCode($client);
    $response = $testCase->withHeaders(['Accept' => 'application/json'])
        ->post('/oauth/token', $testCase->codeExchange($client, $code))
        ->assertOk();

    return [
        'access_token' => (string) $response->json('access_token'),
        'grant' => $testCase->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey()),
        'client' => $client,
    ];
}

/**
 * The real token's header and claims with `$headers` and `$claims` merged in
 * and the `$without` claims or headers removed, signed with the server's key:
 * only a holder of that key can make one.
 *
 * @param  array<string, mixed>  $claims
 * @param  array<string, mixed>  $headers
 * @param  list<string>  $without
 */
function resignedAccessToken(string $realToken, array $claims = [], array $headers = [], array $without = []): string
{
    $decode = static fn (string $part): array => json_decode(base64_decode(strtr($part, '-_', '+/')), true, flags: JSON_THROW_ON_ERROR);
    $encode = static fn (array $part): string => rtrim(strtr(base64_encode(json_encode(array_diff_key($part, array_flip($without)), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)), '+/', '-_'), '=');
    [$header, $payload] = explode('.', $realToken);
    $signingInput = $encode([...$decode($header), ...$headers]).'.'.$encode([...$decode($payload), ...$claims]);
    openssl_sign($signingInput, $signature, (string) config('passport.private_key'), OPENSSL_ALGO_SHA256);

    return $signingInput.'.'.rtrim(strtr(base64_encode($signature), '+/', '-_'), '=');
}

/**
 * A copy of the real token's row under a new id, and the real token re-signed
 * for that id with the given claims, so the binding stays valid.
 *
 * @param  array<string, mixed>  $row
 * @param  array<string, mixed>  $claims
 * @param  list<string>  $without
 */
function copiedAccessToken(string $realToken, array $row, array $claims, array $without = []): string
{
    $realRow = (array) DB::table('oauth_access_tokens')->where('id', (string) Passport::token()->newQuery()->value('id'))->first();
    $tokenId = Str::random(80);
    DB::table('oauth_access_tokens')->insert([...$realRow, ...$row, 'id' => $tokenId]);

    return resignedAccessToken($realToken, [...$claims, 'jti' => $tokenId], without: $without);
}

/**
 * @param  list<string>  $scopes
 */
function signedAccessTokenLike(string $realToken, array $scopes, CarbonImmutable $expiresAt): string
{
    return copiedAccessToken(
        $realToken,
        ['scopes' => json_encode($scopes), 'expires_at' => $expiresAt],
        ['scopes' => $scopes, 'scope' => implode(' ', $scopes), 'exp' => $expiresAt->getTimestamp()],
    );
}

/**
 * Without league's `scopes` claim, or with it null: the door must still
 * refuse it as invalid rather than fail (#22 review N1).
 */
function signedAccessTokenWithoutScopes(string $realToken, bool $hasNullScopesClaim): string
{
    return $hasNullScopesClaim
        ? copiedAccessToken($realToken, ['scopes' => '[]'], ['scopes' => null])
        : copiedAccessToken($realToken, ['scopes' => '[]'], [], ['scopes']);
}

function refusedChallenge(string $description): string
{
    return 'Bearer realm="mcp", error="invalid_token", error_description="'.$description.'", resource_metadata="'.RESOURCE_METADATA_URL.'"';
}

// --- OAuth off: API keys exactly as before (S5, S6) -----------------------------

it('with OAuth off keeps the plain challenge and the API-key door (S5, S6)', function (?string $bearer, int $status): void {
    $this->unwireProduct();
    app()->instance(ApiKeyAuthenticatorContract::class, new FakeApiKeyAuthenticator(['ak_valid']));
    app()->instance(McpCredentialBinderContract::class, $binder = new FakeMcpCredentialBinder);
    McpOAuthRoutes::register();
    registerMcpRoute();

    $response = callMcp($this, $bearer)->assertStatus($status);

    if ($status === 401) {
        $response->assertHeader('WWW-Authenticate', OFF_CHALLENGE);
    } else {
        expect($binder->boundApiKeys)->toHaveCount(1)
            ->and($binder->boundApiKeys[0]->apiKey)->toBe($bearer)
            ->and(request()->attributes->get('mcp_credential'))->toBe($binder->boundApiKeys[0]);
    }
})->with([
    'no credentials' => [null, 401],
    'a token that is no API key: an unknown key, as before' => ['eyJhbGciOiJSUzI1NiJ9.e30.c2ln', 401],
    'an unknown API key' => ['ak_unknown', 401],
    'a valid API key' => ['ak_valid', 200],
]);

// --- OAuth on: both doors ---------------------------------------------------------

it('asks for credentials with the resource metadata and the scope, without an error code (S5)', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    registerMcpRoute();

    callMcp($this, null)
        ->assertStatus(401)
        ->assertHeader('WWW-Authenticate', 'Bearer realm="mcp", scope="mcp:use", resource_metadata="'.RESOURCE_METADATA_URL.'"')
        ->assertExactJson(['message' => 'Authentication required.']);
});

it('lets a valid OAuth token in and binds its grant', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    registerMcpRoute();
    ['access_token' => $accessToken, 'grant' => $grant] = mcpAccessToken($this);

    callMcp($this, $accessToken)
        ->assertOk()
        ->assertJsonPath('credential', GrantRecordData::class)
        ->assertHeaderMissing('WWW-Authenticate');

    expect(app(McpCredentialBinderContract::class)->boundGrants)->toHaveCount(1)
        ->and(app(McpCredentialBinderContract::class)->boundGrants[0]->id)->toBe($grant->id)
        ->and(app(GrantAuthorizerContract::class)->authorizedGrants)->toHaveCount(1);
});

it('keeps API keys working with OAuth on', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    registerMcpRoute();

    callMcp($this, 'ak_valid')->assertOk();
    callMcp($this, 'ak_unknown')->assertStatus(401)->assertHeader('WWW-Authenticate', 'Bearer realm="mcp", error="invalid_token", resource_metadata="'.RESOURCE_METADATA_URL.'"');
});

it('answers 503 for an OAuth token while the keys are missing, and still takes API keys (S8)', function (): void {
    $this->enableOAuth();
    config()->set('passport.private_key', '');
    config()->set('passport.public_key', '');
    $missingKeyDirectory = sys_get_temp_dir().'/mcp-oauth-door-no-keys-'.uniqid('', true);
    mkdir($missingKeyDirectory, 0700);
    Passport::loadKeysFrom($missingKeyDirectory);
    McpOAuthRoutes::register();
    registerMcpRoute();

    callMcp($this, 'eyJhbGciOiJSUzI1NiJ9.e30.c2ln')
        ->assertStatus(503)
        ->assertHeaderMissing('WWW-Authenticate')
        ->assertExactJson(['error' => 'temporarily_unavailable', 'error_description' => 'OAuth is unavailable because Passport keys are missing.']);
    callMcp($this, 'ak_valid')->assertOk();
});

// --- The use-time checks --------------------------------------------

it('enforces a metadata document host block before the client sweep (S37)', function (): void {
    $this->enableOAuth();
    $this->enableClientMetadataDocuments();
    McpOAuthRoutes::register();
    registerMcpRoute();
    $issued = mcpAccessToken($this);

    $metadataUrl = 'https://client.example/oauth-client.json';
    OAuthClientMetadata::query()->where('client_id', $issued['client']->getKey())->sole()->update([
        'registration_source' => 'cimd',
        'metadata_document_url' => $metadataUrl,
        'metadata_document_url_digest' => 'sha256:'.hash('sha256', $metadataUrl),
        'metadata_document_status' => 'valid',
    ]);
    callMcp($this, $issued['access_token'])->assertOk();

    OAuthBlockedRedirectHost::query()->create(['host' => 'client.example', 'match_mode' => 'exact']);

    callMcp($this, $issued['access_token'])->assertUnauthorized()
        ->assertHeader('WWW-Authenticate', refusedChallenge('The access token was revoked.'))
        ->assertJsonPath('error', 'invalid_token');
});

it('refuses a token with a description that says why (S60)', function (Closure $tokenOf, string $description): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    registerMcpRoute();
    $token = $tokenOf($this, mcpAccessToken($this));

    callMcp($this, $token)
        ->assertStatus(401)
        ->assertHeader('WWW-Authenticate', refusedChallenge($description))
        ->assertJsonPath('error', 'invalid_token');

    expect(app(McpCredentialBinderContract::class)->boundGrants)->toBe([]);
})->with([
    'garbage' => [static fn ($testCase, array $issued): string => 'not-a-jwt', 'The access token is not valid.'],
    'expired' => [static fn ($testCase, array $issued): string => signedAccessTokenLike($issued['access_token'], ['mcp:use'], CarbonImmutable::now()->subMinute()), 'The access token expired.'],
    'revoked' => [static function ($testCase, array $issued): string {
        DB::table('oauth_access_tokens')->update(['revoked' => true]);

        return $issued['access_token'];
    }, 'The access token was revoked.'],
    'purged' => [static function ($testCase, array $issued): string {
        DB::table('oauth_access_tokens')->delete();

        return $issued['access_token'];
    }, 'The access token was revoked.'],
    'another audience (S61)' => [static function ($testCase, array $issued): string {
        DB::table('oauth_access_tokens')->update(['audience' => 'https://elsewhere.example/mcp']);

        return $issued['access_token'];
    }, 'The access token is not valid.'],
    'no audience (S61)' => [static function ($testCase, array $issued): string {
        DB::table('oauth_access_tokens')->update(['audience' => null]);

        return $issued['access_token'];
    }, 'The access token is not valid.'],
    'a revoked client (S62)' => [static function ($testCase, array $issued): string {
        $issued['client']->forceFill(['revoked' => true])->save();

        return $issued['access_token'];
    }, 'The access token was revoked.'],
    'a client the package did not register' => [static function ($testCase, array $issued): string {
        OAuthClientMetadata::query()->where('client_id', $issued['client']->getKey())->delete();

        return $issued['access_token'];
    }, 'The access token was revoked.'],
    'a blocked redirect host (S37)' => [static function ($testCase, array $issued): string {
        OAuthBlockedRedirectHost::query()->create(['host' => 'app.example']);

        return $issued['access_token'];
    }, 'The access token was revoked.'],
    'no binding (S63)' => [static function ($testCase, array $issued): string {
        DB::table('oauth_access_tokens')->update(['grant_binding_id' => null]);

        return $issued['access_token'];
    }, 'The access token is not valid.'],
    'bound to another grant (S63)' => [static function ($testCase, array $issued): string {
        DB::table('oauth_access_tokens')->update(['grant_binding_id' => '0195f0a0-0000-7000-8000-0000000000d4']);

        return $issued['access_token'];
    }, 'The access token is not valid.'],
    'a revoked grant, token row untouched (S65)' => [static function ($testCase, array $issued): string {
        $testCase->grantStore()->revoke($issued['grant']->id, null, RevocationReasonEnum::User);

        return $issued['access_token'];
    }, 'The access token was revoked.'],
    'scopes other than mcp:use' => [static fn ($testCase, array $issued): string => signedAccessTokenLike($issued['access_token'], ['mcp:use', 'admin'], CarbonImmutable::now()->addHour()), 'The access token is not valid.'],
    'no scopes claim' => [static fn ($testCase, array $issued): string => signedAccessTokenWithoutScopes($issued['access_token'], false), 'The access token is not valid.'],
    'a null scopes claim' => [static fn ($testCase, array $issued): string => signedAccessTokenWithoutScopes($issued['access_token'], true), 'The access token is not valid.'],
    // RFC 9068 §4: each on a token whose signature, row and grant are valid.
    'typ JWT (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], headers: ['typ' => 'JWT']), 'The access token is not valid.'],
    'no typ (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], without: ['typ']), 'The access token is not valid.'],
    'another issuer (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], ['iss' => 'https://elsewhere.example']), 'The access token is not valid.'],
    'no issuer (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], without: ['iss']), 'The access token is not valid.'],
    'aud another resource, row untouched (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], ['aud' => 'https://elsewhere.example/mcp']), 'The access token is not valid.'],
    'no exp (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], without: ['exp']), 'The access token is not valid.'],
    'no iat (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], without: ['iat']), 'The access token is not valid.'],
    'no sub (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], without: ['sub']), 'The access token is not valid.'],
    'an empty sub (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], ['sub' => '']), 'The access token is not valid.'],
    'no scope (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], without: ['scope']), 'The access token is not valid.'],
    'no jti (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], without: ['jti']), 'The access token is not valid.'],
    'a numeric jti (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], ['jti' => 5]), 'The access token is not valid.'],
    'exp as a string (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], ['exp' => (string) CarbonImmutable::now()->addHour()->getTimestamp()]), 'The access token is not valid.'],
    'iat as a string (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], ['iat' => (string) CarbonImmutable::now()->getTimestamp()]), 'The access token is not valid.'],
    'aud an object with list keys (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], ['aud' => (object) [AuthorizeFlowTestCase::RESOURCE]]), 'The access token is not valid.'],
    'a JSON array payload (S82)' => [static function ($testCase, array $issued): string {
        $signingInput = explode('.', $issued['access_token'])[0].'.'.rtrim(strtr(base64_encode('["'.AuthorizeFlowTestCase::RESOURCE.'"]'), '+/', '-_'), '=');
        openssl_sign($signingInput, $signature, (string) config('passport.private_key'), OPENSSL_ALGO_SHA256);

        return $signingInput.'.'.rtrim(strtr(base64_encode($signature), '+/', '-_'), '=');
    }, 'The access token is not valid.'],
    'no client_id (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], without: ['client_id']), 'The access token is not valid.'],
    'a numeric client_id (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], ['client_id' => 5]), 'The access token is not valid.'],
    'no aud (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], without: ['aud']), 'The access token is not valid.'],
    'an empty aud list (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], ['aud' => []]), 'The access token is not valid.'],
    'aud an object (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], ['aud' => ['resource' => AuthorizeFlowTestCase::RESOURCE]]), 'The access token is not valid.'],
    'aud with a number (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], ['aud' => [5, AuthorizeFlowTestCase::RESOURCE]]), 'The access token is not valid.'],
    'aud with an empty string (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], ['aud' => ['', AuthorizeFlowTestCase::RESOURCE]]), 'The access token is not valid.'],
    'aud the client id, as Passport writes it (S82)' => [static fn ($testCase, array $issued): string => resignedAccessToken($issued['access_token'], ['aud' => (string) $issued['client']->getKey()]), 'The access token is not valid.'],
]);

it('issues RFC 9068 access tokens to MCP clients (S82)', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $before = CarbonImmutable::now()->getTimestamp();
    ['access_token' => $accessToken, 'client' => $client, 'grant' => $grant] = mcpAccessToken($this);
    $token = (new Parser(new JoseEncoder))->parse($accessToken);
    $row = Passport::token()->newQuery()->sole();

    expect($token->headers()->get('typ'))->toBe('at+jwt')
        ->and($token->claims()->get('iss'))->toBe('https://mcp-oauth.test')
        ->and($token->claims()->get('aud'))->toBe([AuthorizeFlowTestCase::RESOURCE])
        ->and($token->claims()->get('client_id'))->toBe((string) $client->getKey())
        ->and($token->claims()->get('scope'))->toBe('mcp:use')
        ->and($token->claims()->get('scopes'))->toBe(['mcp:use'])
        ->and($token->claims()->get('jti'))->toBe($row->getKey())
        ->and($token->claims()->get('iat')->getTimestamp())->toBeGreaterThanOrEqual($before)
        ->and($token->claims()->get('exp')->getTimestamp())->toBe($row->expires_at->getTimestamp())
        // A pseudonym of the user key under the app key, never the key itself.
        ->and($token->claims()->get('sub'))->toBe(hash_hmac('sha256', 'mcp-oauth:access-token-subject:'.$grant->userIdentifier, (string) config('app.key')))
        ->and($token->claims()->get('sub'))->not->toBe($grant->userIdentifier);
});

it('accepts the RFC 9068 typ spellings and an aud list holding the resource (S82)', function (array $headers, array $claims): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    registerMcpRoute();
    ['access_token' => $accessToken] = mcpAccessToken($this);

    callMcp($this, resignedAccessToken($accessToken, $claims, $headers))->assertOk();
})->with([
    'application/at+jwt' => [['typ' => 'application/at+jwt'], []],
    'upper case' => [['typ' => 'AT+JWT'], []],
    'aud list' => [[], ['aud' => ['https://elsewhere.example/mcp', AuthorizeFlowTestCase::RESOURCE]]],
]);

it('reads the Bearer the way League verified it, extra spaces included (S82)', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    registerMcpRoute();
    ['access_token' => $accessToken] = mcpAccessToken($this);

    callMcp($this, '  '.$accessToken.' ')->assertOk();
});

/**
 * The Passport-format JWT a release before RFC 9068 minted, for a token row.
 */
function passportFormatToken(string $tokenId, string $clientId, string $userId): string
{
    $token = new AccessToken($userId, [new Scope('mcp:use')], new BridgeClient($clientId));
    $token->setIdentifier($tokenId);
    $token->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
    $token->setPrivateKey(new CryptKey((string) config('passport.private_key'), null, false));

    return $token->toString();
}

it('keeps MCP tokens, pre-upgrade ones included, off Passport\'s api guard, and lets the product\'s own tokens in (S83)', function (string $switchAfterIssuing, int $mcpStatus): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    registerMcpRoute();
    Route::get('api-user', static fn (Request $request): array => ['id' => $request->user()?->getAuthIdentifier()])->middleware('auth:api');
    ['access_token' => $accessToken, 'client' => $client] = mcpAccessToken($this);
    $row = (array) DB::table('oauth_access_tokens')->sole();
    $legacy = passportFormatToken((string) $row['id'], (string) $client->getKey(), (string) $row['user_id']);
    $productClient = $this->createClient();
    OAuthClientMetadata::query()->where('client_id', $productClient->getKey())->delete();
    DB::table('oauth_access_tokens')->insert([...$row, 'id' => 'product-token', 'client_id' => $productClient->getKey()]);
    $native = passportFormatToken('product-token', (string) $productClient->getKey(), (string) $row['user_id']);
    // Changed after tokens were issued, with no reset: the switch is read per request.
    match ($switchAfterIssuing) {
        'on' => $this->bindAdminSwitch(),
        'unbound' => $this->app->offsetUnset(AdminSwitchContract::class),
        'off' => $this->bindAdminSwitch(false),
        'unwired' => $this->unwireProduct(),
    };
    app()->forgetInstance(ResourceServer::class);
    app()->forgetInstance(McpResourceServer::class);
    // A fresh guard for each call: it remembers the user it resolved.
    $bearer = function (string $token): array {
        $this->app['auth']->forgetGuards();

        return ['Authorization' => 'Bearer '.$token];
    };

    $this->getJson('/api-user', $bearer($native))->assertOk()->assertJsonPath('id', (int) $row['user_id']);
    $this->getJson('/api-user', $bearer($accessToken))->assertUnauthorized();
    $this->getJson('/api-user', $bearer($legacy))->assertUnauthorized();
    // A signed token without `aud` is refused, not a 500 from League's `aud[0]`.
    $this->getJson('/api-user', $bearer(resignedAccessToken($native, without: ['aud'])))->assertUnauthorized();
    // A pre-upgrade token no longer opens /mcp either; a new one does while on.
    callMcp($this, $legacy)->assertUnauthorized();
    callMcp($this, $accessToken)->assertStatus($mcpStatus);
})->with([
    'admin setting on' => ['on', 200],
    'admin switch unbound: off by default' => ['unbound', 401],
    'admin setting off' => ['off', 401],
    'product MCP flag unset' => ['unwired', 401],
]);

it('keeps the product\'s own tokens working on a host without the package tables', function (): void {
    $this->enableOAuth();
    Route::get('api-user', static fn (Request $request): array => ['id' => $request->user()?->getAuthIdentifier()])->middleware('auth:api');
    $productClient = $this->createClient();
    $user = $this->createUser();
    DB::table('oauth_access_tokens')->insert([
        'id' => 'product-token', 'user_id' => $user->getKey(), 'client_id' => $productClient->getKey(),
        'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour(),
    ]);
    $this->unwireProduct();
    Schema::disableForeignKeyConstraints();
    Schema::drop('oauth_client_metadata');

    $this->getJson('/api-user', ['Authorization' => 'Bearer '.passportFormatToken('product-token', (string) $productClient->getKey(), (string) $user->getKey())])
        ->assertOk()
        ->assertJsonPath('id', $user->getKey());
});

/**
 * An MCP token, its pre-upgrade Passport-format twin for the same row, and a
 * native token of a product client, all live.
 *
 * @return array{access_token: string, legacy: string, native: string, user_id: int}
 */
function mcpAndNativeTokens(AuthorizeFlowTestCase $testCase): array
{
    ['access_token' => $accessToken, 'client' => $client] = mcpAccessToken($testCase);
    $row = (array) DB::table('oauth_access_tokens')->sole();
    $productClient = $testCase->createClient();
    OAuthClientMetadata::query()->where('client_id', $productClient->getKey())->delete();
    DB::table('oauth_access_tokens')->insert([...$row, 'id' => 'product-token', 'client_id' => $productClient->getKey()]);

    return [
        'access_token' => $accessToken,
        'legacy' => passportFormatToken((string) $row['id'], (string) $client->getKey(), (string) $row['user_id']),
        'native' => passportFormatToken('product-token', (string) $productClient->getKey(), (string) $row['user_id']),
        'user_id' => (int) $row['user_id'],
    ];
}

it('excludes MCP tokens when PostgreSQL finds the package tables through search_path (S83)', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    Route::get('api-user', static fn (Request $request): array => ['id' => $request->user()?->getAuthIdentifier()])->middleware('auth:api');
    $tokens = mcpAndNativeTokens($this);
    $searchPath = DB::selectOne('show search_path')->search_path;
    // An empty first schema: Laravel's hasTable() looks only there, queries search on.
    DB::statement('create schema mcp_oauth_search_path');
    DB::statement('set search_path to mcp_oauth_search_path, public');

    try {
        expect(Schema::hasTable('oauth_client_metadata'))->toBeFalse()
            ->and(OAuthClientMetadata::query()->exists())->toBeTrue();

        $this->getJson('/api-user', ['Authorization' => 'Bearer '.$tokens['native']])->assertOk()->assertJsonPath('id', $tokens['user_id']);
        $this->app['auth']->forgetGuards();
        $this->getJson('/api-user', ['Authorization' => 'Bearer '.$tokens['legacy']])->assertUnauthorized();
    } finally {
        DB::statement('set search_path to '.$searchPath);
        DB::statement('drop schema mcp_oauth_search_path');
    }
})->skip(fn (): bool => getenv('DB_CONNECTION') !== 'pgsql', 'search_path is PostgreSQL\'s');

it('reads only a missing package table as no MCP tokens, and fails closed on any other error', function (string $table, int $queriesBefore, array $errorInfo, bool $isMissingTable): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $tokens = mcpAndNativeTokens($this);
    // The connection outlives the test; the failure must not.
    $isFailing = true;
    DB::connection((new OAuthClientMetadata)->getConnectionName())->beforeExecuting(static function (string $query, array $bindings, Connection $connection) use ($table, &$queriesBefore, $errorInfo, &$isFailing): void {
        if (! $isFailing || ! str_contains($query, $table) || $queriesBefore-- > 0) {
            return;
        }

        // What PDO reports: the SQLSTATE as the code, and the driver's own errorInfo.
        $error = new PDOException('SQLSTATE['.$errorInfo[0].']: '.$errorInfo[2]);
        $error->errorInfo = $errorInfo;
        $code = new ReflectionProperty(Exception::class, 'code');
        $code->setValue($error, $errorInfo[0]);

        throw new QueryException((string) $connection->getName(), $query, $bindings, $error);
    });
    $verify = static fn () => app(ResourceServer::class)->validateAuthenticatedRequest(new ServerRequest('GET', '/api-user', ['Authorization' => 'Bearer '.$tokens['legacy']]));

    try {
        if ($isMissingTable) {
            expect($verify()->getAttribute('oauth_access_token_id'))->not->toBeNull();
        } else {
            expect($verify)->toThrow(QueryException::class);
        }
    } finally {
        $isFailing = false;
    }
})->with([
    'PostgreSQL: no metadata table' => ['oauth_client_metadata', 0, ['42P01', 7, 'relation "oauth_client_metadata" does not exist'], true],
    'MySQL and MariaDB: no metadata table' => ['oauth_client_metadata', 0, ['42S02', 1146, "Table 'app.oauth_client_metadata' doesn't exist"], true],
    'SQLite: no metadata table' => ['oauth_client_metadata', 0, ['HY000', 1, 'no such table: oauth_client_metadata'], true],
    'permission denied on the metadata table' => ['oauth_client_metadata', 0, ['42501', 7, 'permission denied for table oauth_client_metadata'], false],
    // Laravel's formatted message says "no such table"; the driver's error does not.
    'SQLite: another error that only quotes "no such table"' => ['oauth_client_metadata', 0, ['HY000', 1, 'no such column: "no such table"'], false],
    // League reads the token row first; the package's own read of it must never count as missing.
    'no Passport token table' => ['oauth_access_tokens', 1, ['42P01', 7, 'relation "oauth_access_tokens" does not exist'], false],
]);

it('revokes a pre-upgrade access token and its refresh token for its owner (RFC 7009 §2.1)', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    ['client' => $client] = mcpAccessToken($this);
    $row = (array) DB::table('oauth_access_tokens')->sole();
    $legacy = passportFormatToken((string) $row['id'], (string) $client->getKey(), (string) $row['user_id']);

    $this->post('/oauth/revoke', ['token' => $legacy, 'client_id' => (string) $this->createClient()->getKey()])->assertOk();
    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(1);

    $this->post('/oauth/revoke', ['token' => $legacy, 'client_id' => (string) $client->getKey()])->assertOk();
    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(0)
        ->and(DB::table('oauth_refresh_tokens')->count())->toBe(0);
});

it('never queries the uuid metadata column with a non-UUID client id', function (): void {
    $this->enableOAuth();
    $metadataQueries = [];
    DB::listen(static function (QueryExecuted $query) use (&$metadataQueries): void {
        if (str_contains($query->sql, 'oauth_client_metadata')) {
            $metadataQueries[] = $query->sql;
        }
    });

    expect(OAuthClientMetadata::isRegisteredClient('7'))->toBeFalse()
        ->and(OAuthClientMetadata::wireClientIdOf('legacy-client'))->toBeNull()
        ->and(app(ResourceAccessTokenRepository::class)->getNewToken(new BridgeClient('7'), [], '42'))->not->toBeInstanceOf(McpOAuthAccessToken::class);

    // The binding listener Passport fires after it stores a token.
    event(new AccessTokenCreated('legacy-token', '42', '7'));

    // PostgreSQL would refuse each of these queries (SQLSTATE 22P02).
    expect($metadataQueries)->toBe([]);
});

it('keeps Passport tokens for the product\'s own clients (S82)', function (): void {
    $this->enableOAuth();
    $tokens = app(ResourceAccessTokenRepository::class);

    expect($tokens->getNewToken(new BridgeClient('product-client'), [], '42'))->not->toBeInstanceOf(McpOAuthAccessToken::class)
        ->and($tokens->getNewToken(new BridgeClient((string) Str::uuid()), [], '42'))->not->toBeInstanceOf(McpOAuthAccessToken::class);
});

it('signs with a pass-phrase protected Passport key and refuses an empty one', function (): void {
    $rsa = openssl_pkey_new(['private_key_bits' => 2048]);
    expect(openssl_pkey_export($rsa, $encryptedPem, 'secret'))->toBeTrue();
    $tokenFor = static function (CryptKeyInterface $key): McpOAuthAccessToken {
        $token = new McpOAuthAccessToken('42', [], new BridgeClient('client'), new AccessTokenClaimsData('https://issuer.example', 'https://issuer.example/mcp', 'subject', 'client'), false);
        $token->setIdentifier('token-1');
        $token->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
        $token->setPrivateKey($key);

        return $token;
    };

    [$header, $payload, $signature] = explode('.', $tokenFor(new CryptKey($encryptedPem, 'secret', false))->toString());
    expect(openssl_verify($header.'.'.$payload, base64_decode(strtr($signature, '-_', '+/')), openssl_pkey_get_details($rsa)['key'], OPENSSL_ALGO_SHA256))->toBe(1);

    $emptyKey = new class implements CryptKeyInterface
    {
        public function getKeyPath(): string
        {
            return '';
        }

        public function getPassPhrase(): ?string
        {
            return null;
        }

        public function getKeyContents(): string
        {
            return '';
        }
    };
    expect(fn () => $tokenFor($emptyKey)->toString())->toThrow(RuntimeException::class, 'Private key is empty');
});

it('refuses to sign an RFC 9068 token without an application key, issuer, audience or subject', function (): void {
    $this->enableOAuth();
    $client = $this->createClient();
    config()->set('app.key', '');

    expect(fn () => app(ResourceAccessTokenRepository::class)->getNewToken(new BridgeClient((string) $client->getKey()), [], '42'))
        ->toThrow(RuntimeException::class, 'needs the application key')
        ->and(fn () => new AccessTokenClaimsData('', 'audience', 'subject', 'client'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new AccessTokenClaimsData('issuer', '', 'subject', 'client'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new AccessTokenClaimsData('issuer', 'audience', '', 'client'))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new AccessTokenClaimsData('issuer', 'audience', 'subject', ''))->toThrow(InvalidArgumentException::class);
});

it('validates the Bearer of the request it is given, not the current one (#22 review N4)', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    ['access_token' => $accessToken] = mcpAccessToken($this);
    $requestWith = static fn (string $bearer): Request => Request::create('/mcp', 'POST', server: ['HTTP_AUTHORIZATION' => 'Bearer '.$bearer]);
    $authenticator = app(AccessTokenAuthenticator::class);

    app()->instance('request', $requestWith($accessToken));

    expect($authenticator->authenticate($requestWith('not-a-token')))->toBeInstanceOf(AuthorizationDecisionData::class);

    app()->instance('request', $requestWith('not-a-token'));

    expect($authenticator->authenticate($requestWith($accessToken)))->toBeInstanceOf(GrantRecordData::class);
});

it('renders the product\'s refusal: 403 insufficient_scope or 401 invalid_token', function (AuthorizationDecisionData $decision, int $status, string $challenge): void {
    $this->enableOAuth();
    app()->instance(GrantAuthorizerContract::class, new FakeGrantAuthorizer($decision));
    McpOAuthRoutes::register();
    registerMcpRoute();
    ['access_token' => $accessToken] = mcpAccessToken($this);

    callMcp($this, $accessToken)
        ->assertStatus($status)
        ->assertHeader('WWW-Authenticate', $challenge)
        ->assertExactJson(['error' => $decision->error, 'error_description' => $decision->description]);
})->with([
    'insufficient scope' => [AuthorizationDecisionData::insufficientScope('mcp:write', 'Writing needs mcp:write.'), 403, 'Bearer realm="mcp", error="insufficient_scope", error_description="Writing needs mcp:write.", scope="mcp:write", resource_metadata="'.RESOURCE_METADATA_URL.'"'],
    'owner lost access' => [AuthorizationDecisionData::invalidToken('The owner no longer holds this grant.'), 401, 'Bearer realm="mcp", error="invalid_token", error_description="The owner no longer holds this grant.", resource_metadata="'.RESOURCE_METADATA_URL.'"'],
    'a description with quotes (RFC 6750 §3)' => [AuthorizationDecisionData::invalidToken('Ask the "owner" \\ admin.'), 401, 'Bearer realm="mcp", error="invalid_token", error_description="Ask the \'owner\' \' admin.", resource_metadata="'.RESOURCE_METADATA_URL.'"'],
]);

// --- The failure brake (S74) --------------------------------------------------------

it('answers 429 before reading the credential once an address has failed too often (S74)', function (?string $failingBearer): void {
    $this->freezeSecond();
    $this->enableOAuth();
    app()->instance(ApiKeyAuthenticatorContract::class, new FakeApiKeyAuthenticator(['ak_valid'], ['ak_forbidden']));
    config()->set('mcp-oauth.mcp_auth_failures_per_minute', 3);
    McpOAuthRoutes::register();
    registerMcpRoute();

    foreach (range(1, 3) as $attempt) {
        expect(callMcp($this, $failingBearer)->getStatusCode())->toBeIn([401, 403]);
    }

    $brakeResponse = callMcp($this, 'ak_valid')
        ->assertStatus(429)
        ->assertExactJson(['error' => 'temporarily_unavailable', 'error_description' => 'Too many failed attempts. Try again later.']);

    // The key the design names: one counter per address, whatever the credential.
    expect(RateLimiter::attempts('mcp-auth-failures:v1:127.0.0.1'))->toBe(3)
        ->and($brakeResponse->headers->get('Retry-After'))->toBe('60')
        ->and($brakeResponse->headers->get('RateLimit-Policy'))->toBe('"mcp-auth-failures";q=3;w=60')
        ->and($brakeResponse->headers->get('RateLimit'))->toBe('"mcp-auth-failures";a=0;w=60')
        ->and(app(ApiKeyAuthenticatorContract::class)->authenticatedBearers)->not->toContain('ak_valid');
})->with([
    'unknown API keys (the product\'s 401)' => ['ak_unknown'],
    'forbidden API keys (the product\'s 403)' => ['ak_forbidden'],
    'no credentials' => [null],
    'refused OAuth tokens' => ['not-a-jwt'],
]);

it('does not count a successful call as a failure', function (): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.mcp_auth_failures_per_minute', 2);
    McpOAuthRoutes::register();
    registerMcpRoute();

    foreach (range(1, 4) as $attempt) {
        callMcp($this, 'ak_valid')->assertOk();
    }
});

it('answers a Bearer with no token like no credentials', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    registerMcpRoute();

    $this->withHeaders(['Accept' => 'application/json', 'Authorization' => 'Bearer '])
        ->post('/mcp', ['jsonrpc' => '2.0', 'method' => 'tools/list', 'id' => 1])
        ->assertStatus(401)
        ->assertHeader('WWW-Authenticate', 'Bearer realm="mcp", scope="mcp:use", resource_metadata="'.RESOURCE_METADATA_URL.'"');
});

it('with OAuth off takes any Bearer the product accepts, API-key-shaped or not', function (): void {
    $this->unwireProduct();
    app()->instance(ApiKeyAuthenticatorContract::class, new FakeApiKeyAuthenticator(['legacy-opaque-key']));
    app()->instance(McpCredentialBinderContract::class, $binder = new FakeMcpCredentialBinder);
    McpOAuthRoutes::register();
    registerMcpRoute();

    callMcp($this, 'legacy-opaque-key')->assertOk();

    expect($binder->boundApiKeys)->toHaveCount(1);
});

it('names insufficient_scope when the product refuses an API key with 403', function (): void {
    $this->enableOAuth();
    app()->instance(ApiKeyAuthenticatorContract::class, new FakeApiKeyAuthenticator([], ['ak_forbidden']));
    McpOAuthRoutes::register();
    registerMcpRoute();

    callMcp($this, 'ak_forbidden')
        ->assertStatus(403)
        ->assertHeader('WWW-Authenticate', 'Bearer realm="mcp", error="insufficient_scope", resource_metadata="'.RESOURCE_METADATA_URL.'"');
});

it('judges the wire scopes as a set: repeated mcp:use is fine, none is not', function (array $scopes, int $status): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    registerMcpRoute();
    $issued = mcpAccessToken($this);

    callMcp($this, signedAccessTokenLike($issued['access_token'], $scopes, CarbonImmutable::now()->addHour()))->assertStatus($status);
})->with([
    'mcp:use twice' => [['mcp:use', 'mcp:use'], 200],
    'no scope' => [[], 401],
]);

// --- A browser session is never a credential (S73) ------------------------------

it('refuses a signed-in browser session without a Bearer, even on a route inside web (S73)', function (bool $isInsideWeb): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $middleware = [McpChallengeMiddleware::class, McpBearerAuthenticationMiddleware::class];
    Route::post('mcp', static fn (): string => 'reached the server')
        ->middleware($isInsideWeb ? ['web', ...$middleware] : $middleware);

    // The same group without the door does see the signed-in user: the session is live.
    Route::post('session-check', static fn (Request $request): JsonResponse => new JsonResponse(['isSignedIn' => $request->user() !== null]))
        ->middleware($isInsideWeb ? ['web'] : []);
    $user = $this->createUser();

    $this->actingAs($user)->postJson('/session-check')->assertExactJson(['isSignedIn' => true]);

    $response = $this->actingAs($user)->postJson('/mcp', ['jsonrpc' => '2.0', 'method' => 'tools/list', 'id' => 1]);

    $response->assertUnauthorized()
        ->assertHeader('WWW-Authenticate', 'Bearer realm="mcp", scope="mcp:use", resource_metadata="'.RESOURCE_METADATA_URL.'"');

    expect(app(McpCredentialBinderContract::class)->boundApiKeys)->toBe([])
        ->and(app(McpCredentialBinderContract::class)->boundGrants)->toBe([]);
})->with([
    'outside web' => [false],
    'inside web' => [true],
]);

it('uses the primary for all credential checks when the replica has not received a new token', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    registerMcpRoute();
    $issued = mcpAccessToken($this);
    $connection = Passport::token()->getConnection();
    $replica = $connection->getRawReadPdo();
    $connection->setReadPdo(new PDO('sqlite::memory:'));

    try {
        callMcp($this, $issued['access_token'])->assertOk();
    } finally {
        $connection->setReadPdo($replica);
    }
});
