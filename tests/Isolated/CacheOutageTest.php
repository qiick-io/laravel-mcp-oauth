<?php

declare(strict_types=1);

use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\RateLimiter as CacheRateLimiter;
use Illuminate\Cache\Repository;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Route;
use Qiick\McpOAuth\Contracts\ClientMetadataDocumentFetcherContract;
use Qiick\McpOAuth\Exceptions\OAuthDiagnosticException;
use Qiick\McpOAuth\Http\Middleware\EnsureCacheAvailableMiddleware;
use Qiick\McpOAuth\Http\Middleware\McpBearerAuthenticationMiddleware;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;

uses(AuthorizeFlowTestCase::class);

/**
 * Swaps the store of the rate limiter for one whose given method fails, for a key containing `$keyPart`.
 * The limiters registered at boot stay.
 */
function breakLimiterStore(string $method, string $keyPart = ''): void
{
    $store = new class($method, $keyPart) extends ArrayStore
    {
        public function __construct(private readonly string $method, private readonly string $keyPart)
        {
            parent::__construct();
        }

        public function get($key)
        {
            $this->failOn('get', $key);

            return parent::get($key);
        }

        public function increment($key, $value = 1)
        {
            $this->failOn('increment', $key);

            return parent::increment($key, $value);
        }

        private function failOn(string $method, string $key): void
        {
            if ($method === $this->method && str_contains($key, $this->keyPart)) {
                throw new RuntimeException('Connection refused');
            }
        }
    };
    (new ReflectionProperty(CacheRateLimiter::class, 'cache'))->setValue(app(CacheRateLimiter::class), new Repository($store));
}

function assertOutageReportedOnce(string $message = 'Connection refused'): void
{
    if ($message === 'Connection refused') {
        Exceptions::assertReported(static fn (RuntimeException $exception): bool => $exception->getMessage() === $message);
    } else {
        Exceptions::assertReported(static fn (OAuthDiagnosticException $exception): bool => $exception->getMessage() === $message
            && $exception->getPrevious() === null);
    }

    Exceptions::assertReportedCount(1);
}

const OUTAGE_BODY = ['error' => 'temporarily_unavailable', 'error_description' => 'The service is temporarily unavailable. Try again later.'];

beforeEach(function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    Route::post('mcp', static fn (): string => 'reached')->middleware(McpBearerAuthenticationMiddleware::class);
    Exceptions::fake();
});

it('answers 503 to a client while the cache store is unreachable, and reports why', function (string $method, string $path): void {
    breakLimiterStore('get');

    $this->json($method, $path, [], ['Authorization' => 'Bearer ak_valid'])->assertStatus(503)->assertExactJson(OUTAGE_BODY);
    assertOutageReportedOnce($path === '/mcp' ? 'MCP OAuth bearer rate limiter failed (RuntimeException).' : 'MCP OAuth cache check failed (RuntimeException).');
})->with([
    'register' => ['POST', '/oauth/register'],
    'token' => ['POST', '/oauth/token'],
    'revoke' => ['POST', '/oauth/revoke'],
    'authorize' => ['GET', '/oauth/authorize'],
    '/mcp with a valid API key' => ['POST', '/mcp'],
]);

it('answers 503 when the store fails between the check and the count', function (string $method, string $path): void {
    breakLimiterStore('increment');

    $this->json($method, $path)->assertStatus(503)->assertExactJson(OUTAGE_BODY);
    assertOutageReportedOnce($path === '/mcp' ? 'MCP OAuth bearer rate limiter failed (RuntimeException).' : 'Connection refused');
})->with([
    'register' => ['POST', '/oauth/register'],
    'token' => ['POST', '/oauth/token'],
    'revoke' => ['POST', '/oauth/revoke'],
    'authorize' => ['GET', '/oauth/authorize'],
    '/mcp without a credential' => ['POST', '/mcp'],
]);

it('answers 503 at /mcp when a failure the product throws cannot be counted, and lets a valid key through', function (): void {
    breakLimiterStore('increment');

    $this->postJson('/mcp', [], ['Authorization' => 'Bearer ak_unknown'])->assertStatus(503)->assertExactJson(OUTAGE_BODY);
    assertOutageReportedOnce('MCP OAuth bearer rate limiter failed (RuntimeException).');
    $this->postJson('/mcp', [], ['Authorization' => 'Bearer ak_valid'])->assertOk();
});

it('answers 503 when the quota of a new metadata client cannot be counted', function (): void {
    $this->enableClientMetadataDocuments();
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');
    breakLimiterStore('increment', 'cimd-registration');

    $this->actingAs($this->createUser())->getJson('/oauth/authorize?'.http_build_query([
        'response_type' => 'code',
        'client_id' => 'https://client.example/oauth-client.json',
        'redirect_uri' => AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI,
        'code_challenge' => AuthorizeFlowTestCase::CODE_CHALLENGE,
        'code_challenge_method' => 'S256',
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ]))->assertStatus(503)->assertExactJson(OUTAGE_BODY);
    assertOutageReportedOnce();
});

it('shows a browser on the consent flow the 503 page, never framed', function (string $failingMethod): void {
    breakLimiterStore($failingMethod);

    $response = $this->get('/oauth/authorize', ['Accept' => 'text/html'])->assertStatus(503)->assertHeader('X-Frame-Options', 'DENY');
    expect($response->headers->all('content-security-policy'))->toBe(["frame-ancestors 'none'"]);

    expect($response->headers->get('content-type'))->toStartWith('text/html');
    assertOutageReportedOnce($failingMethod === 'get' ? 'MCP OAuth cache check failed (RuntimeException).' : 'Connection refused');
})->with(['get', 'increment']);

it('leaves an error that is not the rate limiter\'s as it is', function (): void {
    Route::get('failing', static fn () => throw new RuntimeException('Unrelated'))->middleware([EnsureCacheAvailableMiddleware::class, 'throttle:mcp-oauth-token']);

    $this->getJson('/failing')->assertStatus(500);
});

it('keeps discovery up while the cache store is unreachable', function (): void {
    breakLimiterStore('get');

    $this->getJson('/.well-known/oauth-authorization-server')->assertOk();
});
