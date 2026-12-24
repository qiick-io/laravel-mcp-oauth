<?php

declare(strict_types=1);

use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\RateLimiter as CacheRateLimiter;
use Illuminate\Cache\Repository;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Route;
use Qiick\McpOAuth\Http\Middleware\McpBearerAuthenticationMiddleware;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;

uses(AuthorizeFlowTestCase::class);

/** The rate limiter's store stops answering, as Redis does when it is down. */
beforeEach(function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    Route::post('mcp', static fn (): string => 'reached')->middleware(McpBearerAuthenticationMiddleware::class);
    Exceptions::fake();

    $unreachableStore = new class extends ArrayStore
    {
        public function get($key)
        {
            throw new RuntimeException('Connection refused');
        }
    };
    app()->instance(CacheRateLimiter::class, new CacheRateLimiter(new Repository($unreachableStore)));
    RateLimiter::clearResolvedInstance(CacheRateLimiter::class);
});

it('answers 503 to a client while the cache store is unreachable, and reports why', function (string $method, string $path): void {
    $this->json($method, $path, [], ['Authorization' => 'Bearer ak_valid'])
        ->assertStatus(503)
        ->assertExactJson(['error' => 'temporarily_unavailable', 'error_description' => 'The service is temporarily unavailable. Try again later.']);

    Exceptions::assertReported(static fn (RuntimeException $exception): bool => $exception->getMessage() === 'Connection refused');
    Exceptions::assertReportedCount(1);
})->with([
    'register' => ['POST', '/oauth/register'],
    'token' => ['POST', '/oauth/token'],
    'revoke' => ['POST', '/oauth/revoke'],
    'authorize' => ['GET', '/oauth/authorize'],
    '/mcp with a valid API key' => ['POST', '/mcp'],
]);

it('shows a browser on the consent flow the 503 page, never framed', function (): void {
    $response = $this->get('/oauth/authorize', ['Accept' => 'text/html'])->assertStatus(503)->assertHeader('X-Frame-Options', 'DENY');

    expect($response->headers->get('content-type'))->toStartWith('text/html');
    Exceptions::assertReported(static fn (RuntimeException $exception): bool => $exception->getMessage() === 'Connection refused');
});

it('keeps discovery up while the cache store is unreachable', function (): void {
    $this->getJson('/.well-known/oauth-authorization-server')->assertOk();
});
