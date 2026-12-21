<?php

declare(strict_types=1);

use Illuminate\Routing\RouteCollection;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Actions\SwitchMcpOAuthAction;
use Qiick\McpOAuth\Contracts\AdminSwitchContract;
use Qiick\McpOAuth\Events\McpOAuthDisabledEvent;
use Qiick\McpOAuth\Events\McpOAuthEnabledEvent;
use Qiick\McpOAuth\Exceptions\McpOAuthCannotBeEnabledException;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Testing\FakeAdminSwitch;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;

uses(AuthorizeFlowTestCase::class);

/**
 * The admin switch rules: switching on is refused, with a
 * reason, while OAuth could not serve; switching on or off writes the
 * product's store and emits an event. Switching off is always allowed.
 */

/**
 * The product's AdminSwitchContract store, as the action's persist callback sees it.
 *
 * @return object{writes: list<bool>, persist: Closure(bool): void}
 */
function switchStore(): object
{
    $store = new class
    {
        /** @var list<bool> */
        public array $writes = [];
    };
    $store->persist = static function (bool $isEnabled) use ($store): void {
        $store->writes[] = $isEnabled;
    };

    return $store;
}

beforeEach(function (): void {
    Event::fake([McpOAuthEnabledEvent::class, McpOAuthDisabledEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
});

it('refuses to record an opt-in when the product has no admin switch binding', function (): void {
    $this->app->offsetUnset(AdminSwitchContract::class);
    $store = switchStore();

    expect(fn () => app(SwitchMcpOAuthAction::class)->execute(true, null, $store->persist))
        ->toThrow(McpOAuthCannotBeEnabledException::class, 'Bind AdminSwitchContract')
        ->and($store->writes)->toBe([]);
    Event::assertNotDispatched(McpOAuthEnabledEvent::class);
});

it('refuses to switch on unless the package itself serves its routes at the origin', function (Closure $mountRoutes, string $problem): void {
    Route::setRoutes(new RouteCollection);
    $mountRoutes();
    Route::getRoutes()->refreshNameLookups();
    $store = switchStore();

    expect(fn () => app(SwitchMcpOAuthAction::class)->execute(true, null, $store->persist))
        ->toThrow(static fn (McpOAuthCannotBeEnabledException $exception) => expect($exception->getMessage())->toContain($problem));

    expect($store->writes)->toBe([]);
})->with([
    'not mounted' => [static fn () => null, 'POST https://mcp-oauth.test/oauth/token is not served'],
    'mounted under a prefix' => [static fn () => Route::prefix('api')->group(static fn () => McpOAuthRoutes::register()), 'GET https://mcp-oauth.test/oauth/authorize is not served'],
    'mounted for another domain' => [static fn () => Route::domain('other.example')->group(static fn () => McpOAuthRoutes::register()), 'POST https://mcp-oauth.test/oauth/token is not served'],
    'a foreign handler at the token URL' => [static function (): void {
        McpOAuthRoutes::register();
        Route::post('oauth/token', static fn (): string => 'foreign')->name('passport.token');
    }, 'POST https://mcp-oauth.test/oauth/token is served by another handler'],
    'a foreign handler at the advertised revocation URL' => [static function (): void {
        McpOAuthRoutes::register();
        Route::post('oauth/revoke', static fn (): string => 'foreign');
    }, 'POST https://mcp-oauth.test/oauth/revoke is served by another handler'],
    'beside laravel/mcp\'s own OAuth routes' => [static function (): void {
        McpOAuthRoutes::register();
        Route::get('.well-known/oauth-protected-resource/{path}', static fn (): string => '')->where('path', '.*')->name('mcp.oauth.protected-resource.nested');
    }, 'laravel/mcp OAuth route mcp.oauth.protected-resource.nested'],
]);

it('refuses to switch on while a foreign handler answers any advertised URL', function (string $method, string $uri): void {
    Route::setRoutes(new RouteCollection);
    McpOAuthRoutes::register();
    Route::match([$method], $uri, static fn (): string => 'foreign');
    Route::getRoutes()->refreshNameLookups();
    $store = switchStore();

    expect(fn () => app(SwitchMcpOAuthAction::class)->execute(true, null, $store->persist))
        ->toThrow(static fn (McpOAuthCannotBeEnabledException $exception) => expect($exception->getMessage())->toContain("{$method} https://mcp-oauth.test/{$uri} is served by another handler"));
})->with([
    'authorize' => ['GET', 'oauth/authorize'],
    'approve' => ['POST', 'oauth/authorize'],
    'deny' => ['DELETE', 'oauth/authorize'],
    'token' => ['POST', 'oauth/token'],
    'register' => ['POST', 'oauth/register'],
    'revoke' => ['POST', 'oauth/revoke'],
    'authorization server metadata' => ['GET', '.well-known/oauth-authorization-server'],
    'protected resource metadata' => ['GET', '.well-known/oauth-protected-resource'],
    'protected resource metadata at the WWW-Authenticate URL' => ['GET', '.well-known/oauth-protected-resource/mcp'],
]);

it('switches on when the routes are mounted for the issuer\'s own domain', function (): void {
    Route::setRoutes(new RouteCollection);
    Route::domain('mcp-oauth.test')->group(static fn () => McpOAuthRoutes::register());
    Route::getRoutes()->refreshNameLookups();
    $store = switchStore();

    app(SwitchMcpOAuthAction::class)->execute(true, null, $store->persist);

    expect($store->writes)->toBe([true]);
});

it('does not ask for the revocation route while revocation is not advertised', function (): void {
    config()->set('mcp-oauth.revocation_enabled', false);
    Route::setRoutes(new RouteCollection);
    McpOAuthRoutes::register();
    Route::post('oauth/revoke', static fn (): string => 'foreign');
    Route::getRoutes()->refreshNameLookups();
    $store = switchStore();

    app(SwitchMcpOAuthAction::class)->execute(true, null, $store->persist);

    expect($store->writes)->toBe([true]);
});

it('switches on when OAuth can serve, writing the store and telling the product', function (): void {
    $store = switchStore();
    $admin = $this->createUser();
    $this->app->bind(AdminSwitchContract::class, static fn (): FakeAdminSwitch => new FakeAdminSwitch($store->writes === [true]));
    $this->getJson('/.well-known/oauth-authorization-server')->assertNotFound();

    app(SwitchMcpOAuthAction::class)->execute(true, $admin, $store->persist);

    expect($store->writes)->toBe([true]);
    $this->getJson('/.well-known/oauth-authorization-server')->assertOk();
    Event::assertDispatched(McpOAuthEnabledEvent::class, static fn (McpOAuthEnabledEvent $event): bool => $event->actorIdentifier === hash_hmac('sha256', 'mcp-oauth:access-token-subject:'.((string) $admin->getKey()), (string) config('app.key')));
    Event::assertNotDispatched(McpOAuthDisabledEvent::class);
});

it('switches off whatever the state, with or without an actor', function (): void {
    $store = switchStore();
    config()->set('passport.private_key', '');
    config()->set('passport.public_key', '');
    Passport::loadKeysFrom(sys_get_temp_dir().'/mcp-oauth-no-keys-'.uniqid());

    app(SwitchMcpOAuthAction::class)->execute(false, null, $store->persist);

    expect($store->writes)->toBe([false]);
    Event::assertDispatched(McpOAuthDisabledEvent::class, static fn (McpOAuthDisabledEvent $event): bool => $event->actorIdentifier === null);
    Event::assertNotDispatched(McpOAuthEnabledEvent::class);
});

it('refuses to switch on, with the reason, while OAuth could not serve', function (string $state, string $reason): void {
    match ($state) {
        'keys missing' => (static function (): void {
            config()->set('passport.private_key', '');
            config()->set('passport.public_key', '');
            Passport::loadKeysFrom(sys_get_temp_dir().'/mcp-oauth-no-keys-'.uniqid());
        })(),
        'APP_URL not absolute' => config()->set('app.url', 'localhost'),
        'keys that are not keys' => config()->set(['passport.private_key' => 'not a private key', 'passport.public_key' => 'not a public key']),
        'keys from two different pairs' => config()->set('passport.public_key', (string) openssl_pkey_get_details(openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]))['key']),
        'a foreign Passport route' => Route::get('oauth/device', static fn (): string => 'device')->name('passport.device'),
    };
    Route::getRoutes()->refreshNameLookups();
    $store = switchStore();

    expect(fn () => app(SwitchMcpOAuthAction::class)->execute(true, null, $store->persist))
        ->toThrow(static fn (McpOAuthCannotBeEnabledException $exception) => expect($exception->getMessage())->toBe($reason));

    expect($store->writes)->toBe([]);
    Event::assertNotDispatched(McpOAuthEnabledEvent::class);
})->with([
    'keys missing' => ['keys missing', 'OAuth cannot be switched on while the Passport keys are missing: run mcp-oauth:check.'],
    'APP_URL not absolute' => ['APP_URL not absolute', 'APP_URL must be an HTTPS origin. HTTP is allowed only on localhost, 127.0.0.1 or [::1].'],
    'keys that are not keys' => ['keys that are not keys', 'OAuth cannot be switched on: the Passport keys are not a usable matching pair.'],
    'keys from two different pairs' => ['keys from two different pairs', 'OAuth cannot be switched on: the Passport keys are not a usable matching pair.'],
    'a foreign Passport route' => ['a foreign Passport route', 'OAuth cannot be switched on until McpOAuthRoutes::register() alone serves the OAuth routes at the origin: foreign Passport route passport.device.'],
]);

it('refuses to switch on while APP_URL is not a usable issuer', function (string $appUrl): void {
    config()->set('app.url', $appUrl);
    $store = switchStore();

    expect(fn () => app(SwitchMcpOAuthAction::class)->execute(true, null, $store->persist))
        ->toThrow(static fn (McpOAuthCannotBeEnabledException $exception) => expect($exception->getMessage())->toBe('APP_URL must be an HTTPS origin. HTTP is allowed only on localhost, 127.0.0.1 or [::1].'));

    expect($store->writes)->toBe([]);
})->with([
    'no authority, a query' => ['http://?x=1'],
    'no host' => ['http:///path'],
    'public HTTP' => ['http://app.example'],
    'whitespace for a host' => ['https:// app.example'],
    'a query' => ['https://app.example?x=1'],
    'a fragment' => ['https://app.example#top'],
    'userinfo' => ['https://admin@app.example'],
    'another scheme' => ['ftp://app.example'],
]);

it('refuses to switch on while the product MCP flag is off or the schema check fails', function (Closure $breakState, string $reason): void {
    $breakState();
    $store = switchStore();

    expect(fn () => app(SwitchMcpOAuthAction::class)->execute(true, null, $store->persist))
        ->toThrow(McpOAuthCannotBeEnabledException::class, $reason);

    expect($store->writes)->toBe([]);
})->with([
    'product flag off' => [static fn () => config()->set('mcp-oauth.mcp_enabled', 'off'), 'product MCP flag'],
    'schema broken' => [static fn () => Schema::drop('oauth_consent_records'), 'schema check'],
]);
