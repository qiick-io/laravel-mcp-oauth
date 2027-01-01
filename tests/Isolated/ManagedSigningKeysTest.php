<?php

declare(strict_types=1);

use GuzzleHttp\Psr7\ServerRequest;
use Illuminate\Contracts\Encryption\StringEncrypter;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Laravel\Passport\Bridge\Client as PassportClient;
use Laravel\Passport\Passport;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\ResourceServer;
use Qiick\McpOAuth\AccessTokenAuthenticator;
use Qiick\McpOAuth\Actions\SwitchMcpOAuthAction;
use Qiick\McpOAuth\Bridge\ManagedPassportCryptKey;
use Qiick\McpOAuth\Bridge\McpOAuthAccessToken;
use Qiick\McpOAuth\Bridge\McpResourceServer;
use Qiick\McpOAuth\Bridge\ProtectedPassportCryptKey;
use Qiick\McpOAuth\Bridge\ResourceAccessTokenRepository;
use Qiick\McpOAuth\Contracts\AdminSwitchContract;
use Qiick\McpOAuth\Contracts\GrantAuthorizerContract;
use Qiick\McpOAuth\Data\AuthorizationDecisionData;
use Qiick\McpOAuth\Data\GrantOperationData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Data\ManagedSigningKeysData;
use Qiick\McpOAuth\Http\Middleware\McpBearerAuthenticationMiddleware;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Services\ManagedSigningKeysService;
use Qiick\McpOAuth\Services\McpRequestMemoService;
use Qiick\McpOAuth\Testing\FakeAdminSwitch;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Symfony\Component\VarDumper\Cloner\VarCloner;
use Symfony\Component\VarDumper\Dumper\CliDumper;

uses(AuthorizeFlowTestCase::class);

beforeEach(function (): void {
    $this->enableOAuth();
    config()->set(['passport.private_key' => null, 'passport.public_key' => null]);
    Passport::$keyPath = null;
    app()->instance(AdminSwitchContract::class, new class implements AdminSwitchContract
    {
        public bool $isAllowed = true;

        public function isEnabled(): bool
        {
            return $this->isAllowed;
        }
    });
    McpOAuthRoutes::register();
});

it('keeps OAuth unavailable until the configured issuer uses HTTPS', function (): void {
    config()->set('app.url', 'http://mcp-oauth.example.com');

    expect(app(McpOAuthServer::class)->isReady())->toBeFalse();
    $this->getJson('/.well-known/oauth-authorization-server')->assertNotFound();
    $this->getJson('/.well-known/oauth-protected-resource/mcp')->assertNotFound();
    $this->getJson('/oauth/jwks')->assertNotFound();
    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('APP_URL must be an HTTPS origin')
        ->assertFailed();
});

it('serves a wired product with its default setting and manages keys before any admin action', function (): void {
    config()->set(['mcp-oauth.mcp_enabled' => 'product.mcp.enabled', 'product.mcp.enabled' => true]);
    $storedSetting = null;
    $this->app->bind(AdminSwitchContract::class, static function () use (&$storedSetting): FakeAdminSwitch {
        return new FakeAdminSwitch($storedSetting ?? true);
    });

    expect(DB::table('oauth_signing_keys')->exists())->toBeFalse();
    $this->getJson('/.well-known/oauth-authorization-server')->assertOk();
    $this->getJson('/oauth/jwks')->assertOk()->assertJsonCount(1, 'keys');
    expect($storedSetting)->toBeNull()
        ->and(DB::table('oauth_signing_keys')->count())->toBe(1);

    app(SwitchMcpOAuthAction::class)->execute(false, $this->createUser(), static function (bool $isEnabled) use (&$storedSetting): void {
        $storedSetting = $isEnabled;
    });

    expect($storedSetting)->toBeFalse();
    $this->getJson('/.well-known/oauth-authorization-server')->assertNotFound();
    $this->getJson('/oauth/jwks')->assertNotFound();
});

it('issues an MCP access token without Passport key files or environment keys', function (): void {
    $metadata = $this->getJson('/.well-known/oauth-authorization-server')->assertOk();
    $metadata->assertJsonPath('jwks_uri', 'https://mcp-oauth.test/oauth/jwks');
    $publicKeys = $this->getJson('/oauth/jwks')->assertOk();
    $publicKeys->assertJsonCount(1, 'keys');
    $publicKeys->assertJsonMissingPath('keys.0.d');
    $jwk = $publicKeys->json('keys.0');
    $thumbprintPayload = json_encode(['e' => $jwk['e'], 'kty' => $jwk['kty'], 'n' => $jwk['n']], JSON_THROW_ON_ERROR);
    expect($jwk['kid'])->toBe(rtrim(strtr(base64_encode(hash('sha256', $thumbprintPayload, true)), '+/', '-_'), '='))
        ->and($jwk['n'])->toMatch('/^[A-Za-z0-9_-]{342}$/D')
        ->and($jwk['e'])->toBe('AQAB')
        ->and($jwk['kty'])->toBe('RSA')
        ->and($jwk['alg'])->toBe('RS256')
        ->and($jwk['use'])->toBe('sig');

    $client = $this->createClient();
    $authorization = $this->obtainAuthorizationCode($client);
    $token = $this->post('/oauth/token', $this->codeExchange($client, $authorization['code']))->assertOk()->json('access_token');
    $parsed = (new Parser(new JoseEncoder))->parse($token);

    expect($parsed->headers()->get('kid'))->toBe($publicKeys->json('keys.0.kid'));
    expect($parsed->headers()->get('typ'))->toBe('at+jwt')
        ->and($parsed->claims()->get('aud'))->toBe(['https://mcp-oauth.test/mcp'])
        ->and($parsed->claims()->get('sub'))->not->toBe((string) $authorization['user']->getKey());
    expect(app(McpResourceServer::class)->validateAuthenticatedRequest(
        new ServerRequest('POST', '/mcp', ['Authorization' => 'Bearer '.$token]),
    )->getAttribute('oauth_access_token_id'))->toBe($parsed->claims()->get('jti'));
});

it('reads managed keys and blocked hosts once during MCP authentication and refreshes both on the next request', function (): void {
    Route::post('/mcp', static fn (Request $request): array => [
        'hasAuthenticationMemo' => $request->attributes->has(McpRequestMemoService::class),
    ])->middleware(McpBearerAuthenticationMiddleware::class);
    $client = $this->createClient([self::REGISTERED_REDIRECT_URI, 'https://other.example/callback']);
    $authorization = $this->obtainAuthorizationCode($client);
    $token = $this->post('/oauth/token', $this->codeExchange($client, $authorization['code']))->assertOk()->json('access_token');
    $reads = ['oauth_signing_keys' => 0, 'oauth_blocked_redirect_hosts' => 0];

    DB::listen(static function (QueryExecuted $query) use (&$reads): void {
        foreach (array_keys($reads) as $table) {
            if (str_starts_with($query->sql, 'select') && str_contains($query->sql, $table)) {
                $reads[$table]++;
            }
        }
    });

    $this->withToken($token)->postJson('/mcp')->assertOk()->assertJsonPath('hasAuthenticationMemo', false);
    expect($reads)->toBe(['oauth_signing_keys' => 1, 'oauth_blocked_redirect_hosts' => 1]);

    OAuthBlockedRedirectHost::query()->create(['host' => 'other.example']);
    $this->withToken($token)->postJson('/mcp')->assertUnauthorized();
    expect($reads)->toBe(['oauth_signing_keys' => 2, 'oauth_blocked_redirect_hosts' => 2])
        ->and(request()->attributes->has(McpRequestMemoService::class))->toBeFalse();
});

it('keeps the private signing key off the request a product adapter sees during MCP authentication', function (): void {
    Route::post('/mcp', static fn (): array => [])->middleware(McpBearerAuthenticationMiddleware::class);
    $client = $this->createClient();
    $authorization = $this->obtainAuthorizationCode($client);
    $token = $this->post('/oauth/token', $this->codeExchange($client, $authorization['code']))->assertOk()->json('access_token');
    $authorizer = new class implements GrantAuthorizerContract
    {
        public ?string $requestDump = null;

        public function authorize(Request $request, GrantRecordData $grant, GrantOperationData $requestedOperation): AuthorizationDecisionData
        {
            $this->requestDump = print_r($request->attributes->all(), true);

            return AuthorizationDecisionData::allow();
        }
    };
    app()->instance(GrantAuthorizerContract::class, $authorizer);

    $this->withToken($token)->postJson('/mcp')->assertOk();

    expect($authorizer->requestDump)->toContain('PUBLIC KEY')
        ->and($authorizer->requestDump)->not->toContain('PRIVATE KEY')
        ->and(print_r(app(ManagedSigningKeysService::class)->keys(), true))->not->toContain('PRIVATE KEY');
});

it('keeps the private signing key out of dumps, exports, casts, JSON and serialization', function (): void {
    $keys = app(ManagedSigningKeysService::class)->keys();
    $cloner = new VarCloner;
    $dumper = new CliDumper;
    $vardump = (string) $dumper->dump($cloner->cloneVar($keys), true);
    ob_start();
    var_dump($keys);
    $nativeDump = (string) ob_get_clean();

    expect($keys->privateKey())->toContain('PRIVATE KEY')
        ->and($vardump)->toContain('PUBLIC KEY')
        ->and($vardump)->not->toContain('PRIVATE KEY')
        ->and($nativeDump)->not->toContain('PRIVATE KEY')
        ->and(print_r($keys, true))->not->toContain('PRIVATE KEY')
        ->and(var_export($keys, true))->not->toContain('PRIVATE KEY')
        ->and(print_r((array) $keys, true))->not->toContain('PRIVATE KEY')
        ->and(json_encode($keys, JSON_THROW_ON_ERROR))->not->toContain('PRIVATE KEY')
        ->and(fn () => serialize($keys))->toThrow(Exception::class);
});

it('writes UTC signing ring timestamps at provisioning and rotation', function (): void {
    $this->travelTo(now('UTC')->startOfSecond());
    $provisionedAt = now('UTC')->toDateTimeString();
    app(ManagedSigningKeysService::class)->keys();

    $this->travel(1)->minute();
    app(ManagedSigningKeysService::class)->rotate();
    $ring = DB::table('oauth_signing_keys')->first(['created_at', 'updated_at', 'schema_version']);

    expect($ring?->created_at)->toBe($provisionedAt)
        ->and($ring?->updated_at)->toBe(now('UTC')->toDateTimeString())
        ->and($ring?->schema_version)->toBe(1);
});

it('ignores a request attribute that is not an authentication memo', function (): void {
    $request = new Request;
    $request->attributes->set(McpRequestMemoService::class, false);
    $this->app->instance('request', $request);

    expect(McpRequestMemoService::current())->toBeNull();
});

it('revokes an access token for its owner only with managed keys (RFC 7009 §2.1)', function (): void {
    $client = $this->createClient();
    $otherClient = $this->createClient();
    $authorization = $this->obtainAuthorizationCode($client);
    $accessToken = $this->post('/oauth/token', $this->codeExchange($client, $authorization['code']))->assertOk()->json('access_token');

    $this->post('/oauth/revoke', ['token' => $accessToken, 'client_id' => (string) $otherClient->getKey()])->assertOk();
    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(1)
        ->and(DB::table('oauth_refresh_tokens')->count())->toBe(1);

    $this->post('/oauth/revoke', ['token' => $accessToken, 'client_id' => (string) $client->getKey()])->assertOk();
    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(0)
        ->and(DB::table('oauth_refresh_tokens')->count())->toBe(0);
});

it('keeps MCP tokens off Passport\'s api guard with managed keys, pre-upgrade ones included (S83)', function (): void {
    Route::get('api-user', static fn (Request $request): array => ['id' => $request->user()?->getAuthIdentifier()])->middleware('auth:api');
    $client = $this->createClient();
    $authorization = $this->obtainAuthorizationCode($client);
    $accessToken = $this->post('/oauth/token', $this->codeExchange($client, $authorization['code']))->assertOk()->json('access_token');
    // The Passport-format JWT a pre-upgrade release minted for the same row.
    $legacy = new McpOAuthAccessToken((string) $authorization['user']->getKey(), [], new PassportClient((string) $client->getKey()), null, true);
    $legacy->setIdentifier((string) Passport::token()->newQuery()->value('id'));
    $legacy->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
    $legacy->setPrivateKey(new ManagedPassportCryptKey(app(ManagedSigningKeysService::class), 'private'));

    $this->getJson('/api-user', ['Authorization' => 'Bearer '.$accessToken])->assertUnauthorized();
    $this->getJson('/api-user', ['Authorization' => 'Bearer '.$legacy->toString()])->assertUnauthorized();
});

it('signs the product\'s own client tokens with the managed key and Passport\'s claims', function (): void {
    $token = app(ResourceAccessTokenRepository::class)->getNewToken(new PassportClient('product-client'), [], '42');
    $token->setIdentifier('token-1');
    $token->setExpiryDateTime(new DateTimeImmutable('+1 hour'));
    $token->setPrivateKey(new ManagedPassportCryptKey(app(ManagedSigningKeysService::class), 'private'));
    $parsed = (new Parser(new JoseEncoder))->parse($token->toString());

    expect($parsed->headers()->get('typ'))->toBe('JWT')
        ->and($parsed->headers()->get('kid'))->toBe(ManagedSigningKeysData::jwk(app(ManagedSigningKeysService::class)->keys()->publicKey)['kid'])
        ->and($parsed->claims()->get('aud'))->toBe(['product-client'])
        ->and($parsed->claims()->get('sub'))->toBe('42')
        ->and($parsed->claims()->has('iss'))->toBeFalse();
});

it('preserves how Passport represents an empty access token subject', function (): void {
    $tokens = app(ResourceAccessTokenRepository::class);
    $client = new PassportClient('client-1');

    expect($tokens->getNewToken($client, [], '')->getUserIdentifier())->toBeNull()
        ->and($tokens->getNewToken($client, [], '42')->getUserIdentifier())->toBe('42');
});

it('rejects unusable, weak and non-RSA signing keys', function (): void {
    expect(ManagedSigningKeysData::minimumRsaBits())->toBe(2048);
    expect(fn () => new ManagedSigningKeysData(''))->toThrow(RuntimeException::class, 'empty or invalid');
    expect(fn () => new ManagedSigningKeysData('invalid'))->toThrow(RuntimeException::class, 'cannot be read');
    expect(fn () => ManagedSigningKeysData::jwk('invalid'))->toThrow(RuntimeException::class, 'cannot be read');

    $weak = openssl_pkey_new(['private_key_bits' => 1024]);
    expect($weak)->not->toBeFalse();
    expect(openssl_pkey_export($weak, $weakPem))->toBeTrue();
    expect(fn () => new ManagedSigningKeysData($weakPem))->toThrow(RuntimeException::class, 'usable RSA key');

    $elliptic = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    expect($elliptic)->not->toBeFalse();
    expect(openssl_pkey_export($elliptic, $ellipticPem))->toBeTrue();
    expect(fn () => new ManagedSigningKeysData($ellipticPem))->toThrow(RuntimeException::class, 'usable RSA key');
});

it('provides Passport the managed PEMs without materializing either key as a file', function (): void {
    $keys = app(ManagedSigningKeysService::class);
    $public = new ManagedPassportCryptKey($keys, 'public');
    $private = new ManagedPassportCryptKey($keys, 'private');
    $initial = $keys->keys();

    expect($private->getKeyContents())->toBe($initial->privateKey())
        ->and($public->getKeyContents())->toBe($initial->publicKey)
        ->and($private->getKeyPath())->toBe('')
        ->and($private->getPassPhrase())->toBeNull();

    $keys->rotate();
    expect($private->getKeyContents())->not->toBe($initial->privateKey())
        ->and($public->getKeyContents())->not->toBe($initial->publicKey);

    $token = new McpOAuthAccessToken('user', [], new PassportClient('client', 'client', [], false), null, true);
    expect(fn () => $token->setPrivateKey(new CryptKey($initial->privateKey())))->toThrow(LogicException::class, 'managed access token requires');
});

it('rejects missing and malformed authorization headers for the managed verifier', function (string $header): void {
    $request = new ServerRequest('POST', '/mcp', ['Authorization' => $header]);

    expect(fn () => app(ResourceServer::class)->validateAuthenticatedRequest($request))
        ->toThrow(OAuthServerException::class);
})->with(['', 'Bearer', 'Basic credentials', 'Bearer invalid']);

it('keeps an existing external pair authoritative and verifies it in the check', function (): void {
    $keys = app(ManagedSigningKeysService::class);
    $managed = $keys->keys();
    $keys->rotate();
    $current = $keys->keys();
    $this->travel(BoundedPositiveInt::ACCESS_TOKEN_TTL_MINUTES_MAX)->minutes();
    config()->set(['passport.private_key' => $managed->privateKey(), 'passport.public_key' => $managed->publicKey]);

    expect(app(McpOAuthServer::class)->passportKeySource())->toBe('env');
    $this->getJson('/.well-known/oauth-authorization-server')->assertOk()->assertJsonMissingPath('jwks_uri');
    $this->getJson('/oauth/jwks')->assertNotFound();
    expect(app(ResourceServer::class))->toBeInstanceOf(ResourceServer::class);
    $this->artisan('mcp-oauth:rotate-keys')
        ->expectsOutputToContain('Managed signing keys are unavailable')->assertFailed();
    expect($keys->keys()->publicKey)->toBe($current->publicKey);
    $this->artisan('mcp-oauth:check')->expectsOutput('Passport keys: env, usable')->assertSuccessful();

    config()->set('passport.public_key', $current->publicKey);
    $this->artisan('mcp-oauth:check')->expectsOutput('Passport keys: env, missing or unusable')->assertFailed();
});

it('keeps a configured file signing key opaque through the Passport provider', function (): void {
    $keys = app(ManagedSigningKeysService::class)->keys();
    $path = tempnam(sys_get_temp_dir(), 'oauth-signing-key-');
    chmod($path, 0600);

    try {
        file_put_contents($path, $keys->privateKey());
        config()->set(['passport.private_key' => 'file://'.$path, 'passport.public_key' => $keys->publicKey]);

        $server = app(AuthorizationServer::class);
        $key = (new ReflectionProperty(AuthorizationServer::class, 'privateKey'))->getValue($server);
        expect($key)->toBeInstanceOf(ProtectedPassportCryptKey::class)
            ->and($key->getKeyPath())->toBe('file://'.$path)
            ->and($key->getKeyContents())->toBe($keys->privateKey())
            ->and(print_r($key, true))->not->toContain('PRIVATE KEY')
            ->and(fn () => serialize($key))->toThrow(Exception::class);
    } finally {
        unlink($path);
    }
});

it('keeps an incomplete or broken mounted key pair authoritative', function (): void {
    $server = app(McpOAuthServer::class);
    $privatePath = Passport::keyPath('oauth-private.key');
    $publicPath = Passport::keyPath('oauth-public.key');
    file_put_contents($privatePath, 'incomplete mount');
    chmod($privatePath, 0600);

    try {
        expect($server->passportKeySource())->toBe('file')
            ->and($server->hasPassportKeys())->toBeFalse();

        unlink($privatePath);
        symlink($publicPath, $privatePath);

        expect($server->passportKeySource())->toBe('file')
            ->and($server->hasPassportKeys())->toBeFalse()
            ->and(DB::table('oauth_signing_keys')->exists())->toBeFalse();
    } finally {
        unlink($privatePath);
    }
});

it('does not provision or replace a managed key when the deployment switch is off', function (): void {
    $this->unwireProduct();

    $this->getJson('/oauth/jwks')->assertNotFound();
    expect(fn () => app(ResourceServer::class))->toThrow(LogicException::class);
    $this->artisan('mcp-oauth:rotate-keys')
        ->expectsOutputToContain('Managed signing keys are unavailable')->assertFailed();
    expect(DB::table('oauth_signing_keys')->exists())->toBeFalse();

    config()->set('mcp-oauth', array_diff_key(config()->array('mcp-oauth'), ['enabled' => false]));
    expect(app(McpOAuthServer::class)->hasPassportKeys())->toBeFalse()
        ->and(DB::table('oauth_signing_keys')->exists())->toBeFalse();
});

it('returns the same public key across workers with read replicas and retains it during rotation', function (): void {
    $this->freezeSecond();
    $this->withLaggingReadReplica(
        fn (): string => $this->getJson('/oauth/jwks')->assertOk()->json('keys.0.kid'),
        function (string $originalKey): void {
            app()->forgetScopedInstances();
            $this->getJson('/oauth/jwks')->assertOk()->assertJsonPath('keys.0.kid', $originalKey);

            $this->artisan('mcp-oauth:rotate-keys')->expectsOutputToContain('MCP OAuth signing key rotated')->assertSuccessful();
            $this->getJson('/oauth/jwks')->assertOk()
                ->assertJsonCount(2, 'keys')
                ->assertJsonPath('keys.1.kid', $originalKey);
            expect($this->getJson('/oauth/jwks')->json('keys.0.kid'))->not->toBe($originalKey);
            $this->artisan('mcp-oauth:rotate-keys')->expectsOutputToContain('The signing key could not be rotated')->assertFailed();

            $this->travel(BoundedPositiveInt::ACCESS_TOKEN_TTL_MINUTES_MAX)->minutes();
            $this->getJson('/oauth/jwks')->assertOk()->assertJsonCount(1, 'keys');
            $this->artisan('mcp-oauth:rotate-keys')->assertSuccessful();

            $this->travelBack();
        },
    );
});

it('encrypts the shared signing state and requires the previous app key after app key rotation', function (): void {
    $originalAppKey = config('app.key');
    $key = $this->getJson('/oauth/jwks')->assertOk()->json('keys.0.kid');

    expect(DB::table('oauth_signing_keys')->sole()->ciphertext)->not->toContain('PRIVATE KEY', $key);

    config()->set('app.key', 'base64:'.base64_encode(random_bytes(32)));
    app()->forgetInstance('encrypter');
    $this->getJson('/oauth/jwks')->assertServiceUnavailable();

    config()->set('app.previous_keys', [$originalAppKey]);
    app()->forgetInstance('encrypter');
    $this->getJson('/oauth/jwks')->assertOk()->assertJsonPath('keys.0.kid', $key);
});

it('verifies tokens across signing-key rotation and blocks issued credentials while the admin switch is off', function (): void {
    $parser = new Parser(new JoseEncoder);
    $client = $this->createClient();
    $authorization = $this->obtainAuthorizationCode($client);
    $issued = $this->post('/oauth/token', $this->codeExchange($client, $authorization['code']))->assertOk();
    $previousToken = $issued->json('access_token');
    $previousKey = $parser->parse($previousToken)->headers()->get('kid');
    // Keep the worker's existing validator across a rotation by another process.
    $authenticator = app(AccessTokenAuthenticator::class);
    $bearer = Request::create('/mcp', 'POST', server: ['HTTP_AUTHORIZATION' => 'Bearer '.$previousToken]);

    $this->artisan('mcp-oauth:rotate-keys')->assertSuccessful();
    expect($authenticator->authenticate($bearer))->toBeInstanceOf(GrantRecordData::class);

    $renewed = $this->post('/oauth/token', [
        'grant_type' => 'refresh_token',
        'client_id' => $client->getKey(),
        'refresh_token' => $issued->json('refresh_token'),
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ])->assertOk()->json('access_token');
    expect($parser->parse($renewed)->headers()->get('kid'))->not->toBe($previousKey);

    $switch = app(AdminSwitchContract::class);
    $switch->isAllowed = false;
    $this->getJson('/oauth/authorize')->assertNotFound();
    $this->postJson('/oauth/token')->assertNotFound();
    $this->getJson('/oauth/jwks')->assertNotFound();
    $renewedBearer = Request::create('/mcp', 'POST', server: ['HTTP_AUTHORIZATION' => 'Bearer '.$renewed]);
    expect($authenticator->authenticate($renewedBearer))->toBeInstanceOf(AuthorizationDecisionData::class);

    $switch->isAllowed = true;
    expect($authenticator->authenticate($renewedBearer))->toBeInstanceOf(GrantRecordData::class);
});

it('initializes the signing key during the deployment check and reports unreadable key state', function (): void {
    expect(DB::table('oauth_signing_keys')->exists())->toBeFalse();
    $this->artisan('mcp-oauth:check')->expectsOutput('Passport keys: managed, usable')->assertSuccessful();
    DB::table('oauth_signing_keys')->update(['ciphertext' => 'unreadable']);
    $this->artisan('mcp-oauth:check')->expectsOutput('Passport keys: managed, missing or unusable')->assertFailed();
    $this->getJson('/oauth/jwks')->assertServiceUnavailable();
    expect(DB::table('oauth_signing_keys')->sole()->ciphertext)->toBe('unreadable');
});

it('checks the advertised JWKS route and gates unsupported methods when OAuth is disabled', function (): void {
    $this->postJson('/oauth/jwks')->assertMethodNotAllowed();
    $switch = app(AdminSwitchContract::class);
    $switch->isAllowed = false;
    $this->postJson('/oauth/jwks')->assertNotFound();
    $switch->isAllowed = true;

    Route::get('/oauth/jwks', static fn (): string => 'foreign');
    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('GET https://mcp-oauth.test/oauth/jwks is served by another handler')
        ->assertFailed();
});

it('keeps the first key ring when a replica provisions during the initial insert', function (): void {
    $keys = app(ManagedSigningKeysService::class);
    $winningKey = null;
    $isCompeting = false;

    DB::connection()->beforeExecuting(function (string $sql) use (&$winningKey, &$isCompeting): void {
        if (! $isCompeting && str_contains($sql, 'insert into') && str_contains($sql, 'oauth_signing_keys')) {
            $isCompeting = true;
            $winningKey = app(ManagedSigningKeysService::class)->keys()->publicKey;
        }
    });

    expect($keys->keys()->publicKey)->toBe($winningKey)
        ->and(DB::table('oauth_signing_keys')->count())->toBe(1);
});

it('reads an existing key ring without another insert and rotates only the current revision', function (): void {
    $keys = app(ManagedSigningKeysService::class);
    $currentKey = $keys->keys()->publicKey;
    $initialRevision = DB::table('oauth_signing_keys')->sole()->revision;
    DB::table('oauth_signing_keys')->insert(['id' => 'foreign', 'revision' => $initialRevision, 'ciphertext' => 'foreign']);
    $hasCompeted = false;

    DB::connection()->beforeExecuting(function (string $sql) use (&$hasCompeted): void {
        if (str_starts_with($sql, 'insert into') && str_contains($sql, 'oauth_signing_keys')) {
            throw new LogicException('An existing signing ring must only be read.');
        }

        if (! $hasCompeted && str_starts_with($sql, 'update') && str_contains($sql, 'oauth_signing_keys')) {
            $hasCompeted = true;
            DB::table('oauth_signing_keys')->where('id', 'issuer')->update(['revision' => (string) Str::uuid()]);
        }
    });

    expect($keys->keys()->publicKey)->toBe($currentKey);
    expect(fn () => $keys->rotate())->toThrow(RuntimeException::class, 'Another operator rotated');
    expect($keys->keys()->publicKey)->toBe($currentKey);
    $winningRevision = DB::table('oauth_signing_keys')->where('id', 'issuer')->value('revision');
    $keys->rotate();
    expect($keys->keys()->publicKey)->not->toBe($currentKey)
        ->and(DB::table('oauth_signing_keys')->where('id', 'issuer')->value('revision'))->not->toBe($winningRevision)
        ->and(DB::table('oauth_signing_keys')->where('id', 'foreign')->value('ciphertext'))->toBe('foreign');
});

it('fails closed on an invalid persisted signing ring', function (mixed $previousKey, mixed $expiry): void {
    $keys = app(ManagedSigningKeysService::class)->keys();
    $ciphertext = app(StringEncrypter::class)->encryptString(json_encode([
        'private_key' => $keys->privateKey(),
        'previous_public_key' => $previousKey,
        'previous_key_expires_at' => $expiry,
    ], JSON_THROW_ON_ERROR));
    DB::table('oauth_signing_keys')->update(['ciphertext' => $ciphertext]);

    $this->getJson('/oauth/jwks')->assertServiceUnavailable();
    expect(DB::table('oauth_signing_keys')->sole()->ciphertext)->toBe($ciphertext);
})->with([
    'previous expiry without a key' => [null, 100],
    'previous key without an expiry' => ['previous-key', null],
    'wrong previous key type' => [42, 100],
    'wrong expiry type' => ['previous-key', '100'],
]);

it('uses the configured Passport database for signing keys', function (): void {
    config()->set('database.connections.signing-primary', ['driver' => 'sqlite', 'database' => ':memory:']);
    $previousPassport = config('passport.connection');
    config()->set('passport.connection', 'signing-primary');
    $default = DB::getDefaultConnection();
    DB::setDefaultConnection('signing-primary');

    try {
        (require __DIR__.'/../../database/migrations/2026_12_07_100000_create_oauth_signing_keys_table.php')->up();
        (require __DIR__.'/../../database/migrations/2026_12_14_100000_add_bookkeeping_to_oauth_signing_keys_table.php')->up();
        expect(Schema::hasTable('oauth_signing_keys'))->toBeTrue();
    } finally {
        DB::setDefaultConnection($default);
    }

    try {
        $this->getJson('/oauth/jwks')->assertOk();
        expect(DB::table('oauth_signing_keys')->count())->toBe(0)
            ->and(DB::connection('signing-primary')->table('oauth_signing_keys')->count())->toBe(1);
    } finally {
        config()->set('passport.connection', $previousPassport);
    }
});
