<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Laravel\Mcp\Server\Http\Controllers\OAuthRegisterController;
use Qiick\McpOAuth\Contracts\ApiKeyAuthenticatorContract;
use Qiick\McpOAuth\Contracts\ConsentProviderContract;
use Qiick\McpOAuth\Contracts\ConsentViewContract;
use Qiick\McpOAuth\Contracts\GrantAuthorizerContract;
use Qiick\McpOAuth\Contracts\GrantCeilingContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Contracts\McpCredentialBinderContract;
use Qiick\McpOAuth\Exceptions\InvalidMcpOAuthConfigException;
use Qiick\McpOAuth\Http\Controllers\RegisterClientController;
use Qiick\McpOAuth\Laravel\McpOAuthServiceProvider;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Testing\FakeApiKeyAuthenticator;
use Qiick\McpOAuth\Testing\FakeConsentProvider;
use Qiick\McpOAuth\Testing\FakeGrantAuthorizer;
use Qiick\McpOAuth\Testing\FakeGrantStore;
use Qiick\McpOAuth\Testing\FakeMcpCredentialBinder;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\TestGrantCeiling;
use Qiick\McpOAuth\Views\InertiaConsentView;

/**
 * S81 / design §5.6: with `mcp-oauth.enabled` on, boot fails closed when an
 * adapter the OAuth endpoints need is not bound; with it off, a product may
 * install the package before writing its adapters.
 */
function bindEveryAdapter(): void
{
    app()->instance(ConsentProviderContract::class, new FakeConsentProvider(AuthorizeFlowTestCase::defaultConsentOptions()));
    app()->bind(ConsentViewContract::class, InertiaConsentView::class);
    app()->singleton(GrantStoreContract::class, FakeGrantStore::class);
    app()->singleton(GrantCeilingContract::class, TestGrantCeiling::class);
    app()->instance(GrantAuthorizerContract::class, new FakeGrantAuthorizer);
    app()->instance(ApiKeyAuthenticatorContract::class, new FakeApiKeyAuthenticator);
    app()->instance(McpCredentialBinderContract::class, new FakeMcpCredentialBinder);
}

it('boots without adapters while OAuth is off', function (): void {
    config()->set('mcp-oauth.enabled', false);
    app()->offsetUnset(ConsentViewContract::class);

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())->not->toThrow(Exception::class);
});

it('boots with OAuth on once every adapter is bound', function (): void {
    config()->set('mcp-oauth.enabled', true);
    bindEveryAdapter();

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())->not->toThrow(Exception::class);
});

it('fails boot with OAuth on and an adapter missing, naming it', function (string $contract): void {
    config()->set('mcp-oauth.enabled', true);
    bindEveryAdapter();
    app()->offsetUnset($contract);

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())
        ->toThrow(InvalidMcpOAuthConfigException::class, $contract);
})->with([
    ConsentViewContract::class,
    ConsentProviderContract::class,
    GrantStoreContract::class,
    GrantCeilingContract::class,
    GrantAuthorizerContract::class,
    ApiKeyAuthenticatorContract::class,
    McpCredentialBinderContract::class,
]);

it('tells a product without Inertia how to get a consent page', function (): void {
    config()->set('mcp-oauth.enabled', true);
    bindEveryAdapter();
    app()->offsetUnset(ConsentViewContract::class);

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())
        ->toThrow(InvalidMcpOAuthConfigException::class, 'inertiajs/inertia-laravel');
});

it('fails boot with OAuth on beside laravel/mcp\'s own OAuth routes, whose documents follow the request Host (S13)', function (Closure $mountLaravelMcpRoute, string $routeName): void {
    config()->set('mcp-oauth.enabled', true);
    bindEveryAdapter();
    $mountLaravelMcpRoute();
    Route::getRoutes()->refreshNameLookups();

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())
        ->toThrow(
            InvalidMcpOAuthConfigException::class,
            "mcp-oauth is enabled beside laravel/mcp's own OAuth routes [{$routeName}], whose documents follow the request Host. Remove Mcp::oauthRoutes(): McpOAuthRoutes::register() serves them.",
        );
})->with([
    'nested protected resource' => [static fn () => Route::get('.well-known/oauth-protected-resource/{path}', static fn (): string => '')->where('path', '.*')->name('mcp.oauth.protected-resource.nested'), 'mcp.oauth.protected-resource.nested'],
    'nested authorization server' => [static fn () => Route::get('.well-known/oauth-authorization-server/{path}', static fn (): string => '')->where('path', '.*')->name('mcp.oauth.authorization-server.nested'), 'mcp.oauth.authorization-server.nested'],
    'its unguarded registration' => [static fn () => Route::post('oauth/register', OAuthRegisterController::class)->name('mcp.oauth.register'), 'mcp.oauth.register'],
]);

it('boots beside laravel/mcp\'s OAuth routes while OAuth is off', function (): void {
    Route::get('.well-known/oauth-protected-resource/{path}', static fn (): string => '')->where('path', '.*')->name('mcp.oauth.protected-resource.nested');
    Route::getRoutes()->refreshNameLookups();
    config()->set('mcp-oauth.enabled', false);

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())->not->toThrow(Exception::class);
});

it('does not mistake the package\'s own registration route for laravel/mcp\'s', function (): void {
    Route::post('oauth/register', RegisterClientController::class)->name('mcp-oauth.register');
    Route::getRoutes()->refreshNameLookups();

    expect(McpOAuthRoutes::laravelMcpOAuthRouteNames())->toBe([]);
});
