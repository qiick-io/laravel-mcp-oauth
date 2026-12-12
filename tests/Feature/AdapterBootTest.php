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

/**
 * Once the product binds AdminSwitchContract, boot fails closed when an
 * adapter the OAuth endpoints need is not bound; until then, a product may
 * install the package before writing its adapters.
 */
it('boots without adapters while OAuth is off', function (): void {
    $this->unwireProduct();
    app()->offsetUnset(ConsentViewContract::class);

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())->not->toThrow(Exception::class);
});

it('boots with OAuth on once every adapter is bound', function (): void {
    $this->wireProduct();
    $this->bindEveryAdapter();

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())->not->toThrow(Exception::class);
});

it('fails boot with OAuth on and an adapter missing, naming it', function (string $contract): void {
    $this->wireProduct();
    $this->bindEveryAdapter();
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
    $this->wireProduct();
    $this->bindEveryAdapter();
    app()->offsetUnset(ConsentViewContract::class);

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())
        ->toThrow(InvalidMcpOAuthConfigException::class, 'inertiajs/inertia-laravel');
});

it('fails boot with OAuth on beside laravel/mcp\'s own OAuth routes, whose documents follow the request Host (S13)', function (Closure $mountLaravelMcpRoute, string $routeName): void {
    $this->wireProduct();
    $this->bindEveryAdapter();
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
    $this->unwireProduct();

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())->not->toThrow(Exception::class);
});

it('does not mistake the package\'s own registration route for laravel/mcp\'s', function (): void {
    Route::post('oauth/register', RegisterClientController::class)->name('mcp-oauth.register');
    Route::getRoutes()->refreshNameLookups();

    expect(McpOAuthRoutes::laravelMcpOAuthRouteNames())->toBe([]);
});
