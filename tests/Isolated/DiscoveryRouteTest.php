<?php

declare(strict_types=1);

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Route;
use Laravel\Mcp\Server\Middleware\AddWwwAuthenticateHeader;
use Qiick\McpOAuth\Contracts\AdminSwitchContract;
use Qiick\McpOAuth\Contracts\RevocationSwitchContract;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Testing\FakeAdminSwitch;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;

uses(AuthorizeFlowTestCase::class);

/**
 * RFC 8414 and RFC 9728 documents: built from APP_URL only, honest about what is on,
 * and gone with OAuth off.
 */
const AUTHORIZATION_SERVER_METADATA = [
    'issuer' => 'https://mcp-oauth.test',
    'authorization_endpoint' => 'https://mcp-oauth.test/oauth/authorize',
    'token_endpoint' => 'https://mcp-oauth.test/oauth/token',
    'registration_endpoint' => 'https://mcp-oauth.test/oauth/register',
    'revocation_endpoint' => 'https://mcp-oauth.test/oauth/revoke',
    'scopes_supported' => ['mcp:use'],
    'response_types_supported' => ['code'],
    'grant_types_supported' => ['authorization_code', 'refresh_token'],
    'code_challenge_methods_supported' => ['S256'],
    'token_endpoint_auth_methods_supported' => ['none', 'client_secret_basic', 'client_secret_post'],
    'revocation_endpoint_auth_methods_supported' => ['none', 'client_secret_basic', 'client_secret_post'],
    'authorization_response_iss_parameter_supported' => true,
];

const PROTECTED_RESOURCE_METADATA = [
    'resource' => 'https://mcp-oauth.test/mcp',
    'authorization_servers' => ['https://mcp-oauth.test'],
    'scopes_supported' => ['mcp:use'],
    'bearer_methods_supported' => ['header'],
];

it('publishes the authorization server metadata, root and nested', function (string $path): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    $this->getJson($path)
        ->assertOk()
        ->assertExactJson(AUTHORIZATION_SERVER_METADATA);
})->with([
    'root' => ['/.well-known/oauth-authorization-server'],
    'nested' => ['/.well-known/oauth-authorization-server/mcp'],
]);

it('publishes the protected resource metadata, root and for the MCP path', function (string $path): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    $this->getJson($path)
        ->assertOk()
        ->assertExactJson(PROTECTED_RESOURCE_METADATA);
})->with([
    'root' => ['/.well-known/oauth-protected-resource'],
    'nested' => ['/.well-known/oauth-protected-resource/mcp'],
]);

it('follows a custom MCP path', function (): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.mcp_path', 'ai/mcp');
    McpOAuthRoutes::register();

    $this->getJson('/.well-known/oauth-protected-resource/ai/mcp')
        ->assertOk()
        ->assertJsonPath('resource', 'https://mcp-oauth.test/ai/mcp');

    $this->getJson('/.well-known/oauth-protected-resource/mcp')->assertNotFound();
});

it('describes no resource other than the MCP endpoint', function (string $path): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    $this->getJson('/.well-known/oauth-protected-resource/'.$path)->assertNotFound();
})->with(['api', 'mcp/other', 'mcpx']);

it('builds every URL from APP_URL, never from the Host header', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $hostileServer = ['HTTP_HOST' => 'evil.example', 'HTTP_X_FORWARDED_HOST' => 'evil.example'];

    $authorizationServer = $this->getJson('/.well-known/oauth-authorization-server', $hostileServer)->json();
    $protectedResource = $this->call('GET', '/.well-known/oauth-protected-resource/mcp', server: $hostileServer)->json();

    expect(json_encode([$authorizationServer, $protectedResource]))->not->toContain('evil.example')
        ->and($authorizationServer)->toBe(AUTHORIZATION_SERVER_METADATA);
});

it('with OAuth off answers every discovery document like a missing route', function (string $path): void {
    config()->set('app.debug', false);
    $this->unwireProduct();
    $unregisteredResponse = $this->getJson($path);

    McpOAuthRoutes::register();

    $gatedResponse = $this->getJson($path);

    expect($gatedResponse->getStatusCode())->toBe(404)
        ->and($gatedResponse->getContent())->toBe($unregisteredResponse->getContent());
})->with([
    '/.well-known/oauth-authorization-server',
    '/.well-known/oauth-authorization-server/mcp',
    '/.well-known/oauth-protected-resource',
    '/.well-known/oauth-protected-resource/mcp',
]);

it('with OAuth off matches an unregistered discovery path on every method', function (string $method, string $path): void {
    config()->set('app.debug', false);
    $this->unwireProduct();
    $unregisteredResponse = $this->call($method, $path, server: ['HTTP_ACCEPT' => 'application/json']);

    McpOAuthRoutes::register();

    $gatedResponse = $this->call($method, $path, server: ['HTTP_ACCEPT' => 'application/json']);

    expect($gatedResponse->getStatusCode())->toBe(404)
        ->and($gatedResponse->getStatusCode())->toBe($unregisteredResponse->getStatusCode())
        ->and($gatedResponse->headers->get('Allow'))->toBeNull();

    if ($method !== 'HEAD') {
        expect($gatedResponse->getContent())->toBe($unregisteredResponse->getContent());
    }
})->with(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'QUERY'])->with([
    '/.well-known/oauth-authorization-server',
    '/.well-known/oauth-authorization-server/mcp',
    '/.well-known/oauth-protected-resource',
    '/.well-known/oauth-protected-resource/mcp',
]);

it('with OAuth on answers 405 to a write on a discovery document', function (string $method, string $path): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    $this->json($method, $path)->assertStatus(405)->assertHeader('Allow', 'GET, HEAD');
})->with(['POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])->with([
    '/.well-known/oauth-authorization-server',
    '/.well-known/oauth-authorization-server/mcp',
    '/.well-known/oauth-protected-resource',
    '/.well-known/oauth-protected-resource/mcp',
]);

it('follows the admin setting between requests in the same worker, with no reset', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $isAdminSettingOn = false;
    $this->app->bind(AdminSwitchContract::class, static function () use (&$isAdminSettingOn): FakeAdminSwitch {
        return new FakeAdminSwitch($isAdminSettingOn);
    });

    $this->getJson('/.well-known/oauth-authorization-server')->assertNotFound();

    $isAdminSettingOn = true;
    $this->getJson('/.well-known/oauth-authorization-server')->assertOk();

    $isAdminSettingOn = false;
    $this->getJson('/.well-known/oauth-authorization-server')->assertNotFound();

    $this->app->offsetUnset(AdminSwitchContract::class);
    $this->getJson('/.well-known/oauth-authorization-server')->assertNotFound();
});

it('answers a missing route, not a 500, when the admin switch factory throws', function (): void {
    config()->set('app.debug', false);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $this->app->bind(AdminSwitchContract::class, static function (): never {
        throw new RuntimeException('settings store unavailable');
    });

    $this->getJson('/.well-known/oauth-authorization-server')->assertNotFound();
    $this->postJson('/oauth/register', ['redirect_uris' => ['https://app.example/callback']])->assertNotFound();
});

it('serves the nested authorization server document only for the MCP path', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    // RFC 8414 §3.3: the issuer has no path, so another nested path would name the wrong issuer.
    $this->getJson('/.well-known/oauth-authorization-server/tenant/other')->assertNotFound();
});

it('leaves the /mcp challenge of laravel/mcp as if the package were absent', function (bool $isOAuthEnabled): void {
    if ($isOAuthEnabled) {
        $this->enableOAuth();
    } else {
        $this->unwireProduct();
    }

    McpOAuthRoutes::register();
    Route::get('/mcp', static fn () => response('', 401))
        ->middleware(AddWwwAuthenticateHeader::class);

    // Off, a discovery pointer would lead to a 404; on, laravel/mcp would build it from the request host.
    // The package's own challenge comes with the /mcp door; clients find the documents at the well-known paths.
    $this->get('/mcp')
        ->assertStatus(401)
        ->assertHeader('WWW-Authenticate', 'Bearer realm="mcp", error="invalid_token"');
})->with(['OAuth off' => [false], 'OAuth on' => [true]]);

it('neither serves nor advertises revocation when revocation_enabled is off', function (): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.revocation_enabled', false);
    McpOAuthRoutes::register();

    $this->getJson('/.well-known/oauth-authorization-server')
        ->assertOk()
        ->assertExactJson(Arr::except(AUTHORIZATION_SERVER_METADATA, ['revocation_endpoint', 'revocation_endpoint_auth_methods_supported']));
    $this->postJson('/oauth/revoke', ['token' => 'anything'])->assertNotFound();
});

it('follows the product revocation setting on every request, with no env switch', function (): void {
    $this->enableOAuth();
    $setting = new class implements RevocationSwitchContract
    {
        public ?bool $isOn = false;

        public function isEnabled(): bool
        {
            return $this->isOn ?? throw new RuntimeException('settings store down');
        }
    };
    $this->app->instance(RevocationSwitchContract::class, $setting);
    McpOAuthRoutes::register();

    $shipped = require dirname(__DIR__, 2).'/config/mcp-oauth.php';
    expect($shipped['revocation_enabled'])->toBeTrue()
        ->and(file_get_contents(dirname(__DIR__, 2).'/config/mcp-oauth.php'))->not->toContain('MCP_OAUTH_REVOCATION_ENABLED');

    $this->getJson('/.well-known/oauth-authorization-server')->assertOk()->assertJsonMissingPath('revocation_endpoint');
    // Absent for every method and before the throttle: a 1/minute limit never answers 429 or 405.
    RateLimiter::for('mcp-oauth-revoke', static fn (): Limit => Limit::perMinute(1));
    $this->postJson('/oauth/revoke', ['token' => 'anything'])->assertNotFound();
    $this->postJson('/oauth/revoke', ['token' => 'anything'])->assertNotFound();
    $this->getJson('/oauth/revoke')->assertNotFound();
    $this->call('QUERY', '/oauth/revoke')->assertNotFound();
    RateLimiter::for('mcp-oauth-revoke', static fn (): Limit => Limit::none());

    $setting->isOn = true;
    $this->getJson('/oauth/revoke')->assertMethodNotAllowed();
    $this->call('QUERY', '/oauth/revoke')->assertMethodNotAllowed();
    $this->getJson('/.well-known/oauth-authorization-server')->assertOk()
        ->assertJsonPath('revocation_endpoint', 'https://mcp-oauth.test/oauth/revoke');
    $this->postJson('/oauth/revoke', ['token' => 'anything'])->assertBadRequest(); // reaches RFC 7009 client authentication

    // An unreadable setting keeps revocation, the protective state, available.
    $setting->isOn = null;
    $this->getJson('/.well-known/oauth-authorization-server')->assertOk()
        ->assertJsonPath('revocation_endpoint', 'https://mcp-oauth.test/oauth/revoke');
});
