<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Qiick\McpOAuth\McpOAuthRoutes;

it('registers DCR when no passport routes exist', function (): void {
    McpOAuthRoutes::register();

    expect(Route::has('mcp-oauth.register'))->toBeTrue();
});

it('names every package route under the mcp-oauth namespace, apart from Passport\'s', function (): void {
    $routeNamesOf = static fn (): array => array_values(array_filter(array_map(
        static fn ($route): ?string => $route->getName(),
        Route::getRoutes()->getRoutes(),
    )));
    // The framework may register its own routes (storage.local on Laravel 12).
    $existingRouteNames = $routeNamesOf();

    McpOAuthRoutes::register();

    $packageRouteNames = array_values(array_diff($routeNamesOf(), $existingRouteNames));

    expect($packageRouteNames)->toContain(
        'mcp-oauth.register',
        'mcp-oauth.authorization-server',
        'mcp-oauth.authorization-server.mcp',
        'mcp-oauth.protected-resource',
        'mcp-oauth.protected-resource.mcp',
    )->and(array_filter($packageRouteNames, static fn (string $routeName): bool => ! str_starts_with($routeName, 'mcp-oauth.') && ! str_starts_with($routeName, 'passport.')))->toBe([]);
});

it('ignores unnamed and non-passport named routes', function (): void {
    Route::get('unnamed', fn () => 'x');
    Route::get('named', fn () => 'x')->name('app.dashboard');

    expect(fn () => McpOAuthRoutes::register())->not->toThrow(LogicException::class);
});

it('throws when any passport-prefixed route name is already registered', function (): void {
    Route::get('oauth/authorize', fn () => 'x')->name('passport.authorizations.authorize');

    try {
        McpOAuthRoutes::register();
        expect(false)->toBeTrue('expected LogicException');
    } catch (LogicException $exception) {
        expect($exception->getMessage())->toBe(
            'McpOAuthRoutes::register() refuses to run beside foreign Passport route [passport.authorizations.authorize]. '
            .'This package requires exclusive ownership of the Passport OAuth routes.',
        );
    }
});

it('keeps scanning after a non-passport named route for a later passport name', function (): void {
    Route::get('first', fn () => 'x')->name('app.first');
    Route::get('second', fn () => 'x')->name('passport.token');

    expect(fn () => McpOAuthRoutes::register())
        ->toThrow(LogicException::class, 'passport.token');
});
