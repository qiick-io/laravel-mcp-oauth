<?php

declare(strict_types=1);

use GuzzleHttp\Psr7\ServerRequest;
use Illuminate\Cache\ApcStore;
use Illuminate\Cache\ApcWrapper;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\Events\KeyWritten;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Cache\Repository;
use Illuminate\Container\Container;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Events\RouteMatched;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Context;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Facades\View;
use Illuminate\Support\Sleep;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Inertia\Inertia;
use Inertia\ProvidesInertiaProperties;
use Inertia\RenderContext;
use Inertia\ResponseFactory;
use Inertia\Ssr\SsrState;
use Inertia\SupportsLiveUpdates;
use Laravel\Passport\Bridge\ClientRepository as PassportClientRepository;
use Laravel\Passport\Bridge\User;
use Laravel\Passport\Client;
use Laravel\Passport\Contracts\AuthorizationViewResponse;
use Laravel\Passport\Passport;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\Uri\UriString;
use Qiick\McpOAuth\Actions\BlockClientAction;
use Qiick\McpOAuth\Contracts\ConsentProviderContract;
use Qiick\McpOAuth\Contracts\ConsentViewContract;
use Qiick\McpOAuth\Data\ClientInfoData;
use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Data\ConsentOptionData;
use Qiick\McpOAuth\Data\ConsentOptionsData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Events\McpConsentApprovedEvent;
use Qiick\McpOAuth\Events\McpConsentDeniedEvent;
use Qiick\McpOAuth\Exceptions\InvalidMcpOAuthConfigException;
use Qiick\McpOAuth\Http\Controllers\AuthorizeClientController;
use Qiick\McpOAuth\Http\Middleware\ValidateAuthorizationRequestMiddleware;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\ConsentPreviewService;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\PendingAuthorizationRequestService;
use Qiick\McpOAuth\Testing\FakeConsentProvider;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\ForeignAuthorizationRequest;
use Qiick\McpOAuth\Tests\Support\SkippingAuthorizationClient;
use Qiick\McpOAuth\Tests\Support\TestGrantCeiling;
use Qiick\McpOAuth\Tests\Support\TestUser;

uses(AuthorizeFlowTestCase::class);

const INERTIA_HEADERS = ['X-Inertia' => 'true', 'Accept' => 'text/html, application/xhtml+xml'];

/** Echoes the validated choices so the test can check the product preview boundary. */
final class ConsentTestPreviewController
{
    public function __invoke(Request $request, ConsentPreviewService $preview): JsonResponse
    {
        return response()->json(['scopes' => $preview->decision($request)->scopes]);
    }
}

beforeEach(function (): void {
    RateLimiter::clear('authorize');
});

/**
 * Signs the user in, renders the consent page through the default Inertia
 * view and returns its props (the pending request now sits in the session).
 *
 * @param  array<string, mixed>  $queryOverrides
 * @return array<string, mixed>
 */
function renderConsentPage(AuthorizeFlowTestCase $testCase, TestUser $user, Client $client, array $queryOverrides = []): array
{
    $response = $testCase->actingAs($user)
        ->get(authorizeUrlFor($testCase, $client, $queryOverrides), INERTIA_HEADERS);

    $response->assertOk()->assertJsonPath('component', 'oauth/authorize');

    /** @var array<string, mixed> $props */
    $props = $response->json('props');

    return $props;
}

/**
 * @param  array<string, mixed>  $overrides
 */
function authorizeUrlFor(AuthorizeFlowTestCase $testCase, Client $client, array $overrides = []): string
{
    $reflection = new ReflectionMethod($testCase, 'authorizeUrl');

    return $reflection->invoke($testCase, $client, $overrides);
}

/**
 * @return array<string, mixed>
 */
function validApproval(string $authToken, array $overrides = []): array
{
    // A null override removes the field, as a form that never sent it.
    return array_filter(array_merge([
        'auth_token' => $authToken,
        'scopes' => ['mcp:read'],
        'role' => 'editor',
        'resources' => ['news'],
        'all_resources' => false,
    ], $overrides), static fn (mixed $value): bool => $value !== null);
}

/**
 * @return array<string, string>
 */
function queryOfLocation(string $location): array
{
    $query = (string) UriString::parse($location)['query'];
    parse_str($query, $parameters);

    /** @var array<string, string> $parameters */
    return $parameters;
}

it('authorizes a just-registered client while its registration has not replicated', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $user = $this->createUser();

    $this->withLaggingReadReplica(
        fn (): Client => $this->createClient(),
        function (Client $client) use ($user): void {
            renderConsentPage($this, $user, $client);
        },
    );
});

it('refuses to open consent for a blocked client even while the replica reports it active', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $this->actingAs($this->createUser());

    $this->withLaggingReadReplica(
        static fn () => app(BlockClientAction::class)->execute($client, null),
        function () use ($client): void {
            $this->get($this->authorizeUrl($client))
                ->assertBadRequest()
                ->assertJsonPath('error', 'invalid_client');
        },
    );
});

it('refuses pending consent for a blocked client even while the replica reports it active', function (string $method): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);

    $this->withLaggingReadReplica(
        static fn () => app(BlockClientAction::class)->execute($client, null),
        function () use ($method, $props): void {
            $this->call($method, '/oauth/authorize', validApproval($props['authToken']))
                ->assertForbidden()
                ->assertHeaderMissing('Location');
        },
    );

    expect(OAuthConsentRecord::query()->exists())->toBeFalse()
        ->and(Passport::authCode()->newQuery()->exists())->toBeFalse();
})->with(['approve' => ['POST'], 'deny' => ['DELETE']]);

it('refuses approval when the client is blocked after the pending request was checked', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    app()->instance(ConsentProviderContract::class, new FakeConsentProvider(
        AuthorizeFlowTestCase::defaultConsentOptions(),
        static function () use ($client): void {
            // The block commits after the pending client was read and before approval locks it.
            app(BlockClientAction::class)->execute($client, null);
        },
    ));
    $props = renderConsentPage($this, $this->createUser(), $client);

    $this->post('/oauth/authorize', validApproval($props['authToken']), ['Accept' => 'application/json'])
        ->assertForbidden()
        ->assertJsonPath('message', 'There is no pending authorization request for this user.')
        ->assertHeaderMissing('Location')
        ->assertSessionMissing(['authToken', 'authRequest']);

    expect($this->hasPendingAuthorization($props['authToken']))->toBeFalse();

    expect($this->grantStore()->replacedDecisions)->toBe([])
        ->and(OAuthConsentRecord::query()->exists())->toBeFalse()
        ->and(Passport::authCode()->newQuery()->exists())->toBeFalse();
});

// --- Off gate --------------------------------------------------

it('with OAuth off matches an unregistered /oauth/authorize on every method', function (string $method, string $accept): void {
    config()->set('app.debug', false);
    $this->unwireProduct();
    $server = ['HTTP_ACCEPT' => $accept];

    $unregisteredResponse = $this->call($method, '/oauth/authorize?client_id=x', server: $server);

    McpOAuthRoutes::register();

    $gatedResponse = $this->call($method, '/oauth/authorize?client_id=x', server: $server);

    expect($gatedResponse->getStatusCode())->toBe(404)
        ->and($gatedResponse->getStatusCode())->toBe($unregisteredResponse->getStatusCode())
        ->and($gatedResponse->headers->get('Allow'))->toBe($unregisteredResponse->headers->get('Allow'))
        ->and($gatedResponse->headers->get('X-Frame-Options'))->toBeNull()
        ->and($gatedResponse->headers->has('Set-Cookie'))->toBe($unregisteredResponse->headers->has('Set-Cookie'));

    if ($method !== 'HEAD') {
        expect($gatedResponse->getContent())->toBe($unregisteredResponse->getContent())
            ->and($gatedResponse->headers->get('Content-Type'))->toBe($unregisteredResponse->headers->get('Content-Type'));
    }
})->with(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'QUERY'])
    ->with(['application/json', 'text/html']);

it('with OAuth off matches an unregistered consent preview on every method', function (string $method): void {
    config()->set('app.debug', false);
    $this->unwireProduct();
    $server = ['HTTP_ACCEPT' => 'application/json'];

    $unregisteredResponse = $this->call($method, '/oauth/authorize/effective-access', server: $server);

    McpOAuthRoutes::register(ConsentTestPreviewController::class);

    $gatedResponse = $this->call($method, '/oauth/authorize/effective-access', server: $server);

    expect($gatedResponse->getStatusCode())->toBe(404)
        ->and($gatedResponse->headers->get('Allow'))->toBe($unregisteredResponse->headers->get('Allow'));

    if ($method !== 'HEAD') {
        expect($gatedResponse->getContent())->toBe($unregisteredResponse->getContent());
    }
})->with(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'QUERY']);

it('answers 405 with Allow: GET, HEAD on the consent preview for other methods when OAuth is on', function (string $method): void {
    $this->enableOAuth();
    McpOAuthRoutes::register(ConsentTestPreviewController::class);

    $this->withoutMiddleware(ValidateCsrfToken::class)
        ->call($method, '/oauth/authorize/effective-access')
        ->assertMethodNotAllowed()
        ->assertHeader('Allow', 'GET, HEAD');
})->with(['POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'QUERY']);

it('answers 405 with the allowed methods when OAuth is on', function (string $method): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    $this->call($method, '/oauth/authorize')
        ->assertStatus(405)
        ->assertHeader('Allow', 'GET, HEAD, POST, DELETE');
})->with(['PUT', 'PATCH', 'OPTIONS']);

it('answers a browser 503 page and a JSON 503 when Passport keys are missing', function (): void {
    $this->enableOAuth();
    config()->set('passport.private_key', '');
    config()->set('passport.public_key', '');
    $missingKeyDirectory = sys_get_temp_dir().'/mcp-oauth-authorize-no-keys-'.uniqid('', true);
    mkdir($missingKeyDirectory, 0700);
    Passport::loadKeysFrom($missingKeyDirectory);
    McpOAuthRoutes::register();
    $client = $this->createClient();

    $browserResponse = $this->get($this->authorizeUrl($client), ['Accept' => 'text/html']);

    $browserResponse->assertStatus(503);
    expect($browserResponse->headers->get('Content-Type'))->toStartWith('text/html')
        ->and($browserResponse->getContent())->toContain('temporarily unavailable');

    $this->getJson($this->authorizeUrl($client))
        ->assertStatus(503)
        ->assertJsonPath('error', 'temporarily_unavailable');
});

// --- Authorization request checks: JSON, never a redirect (RFC 6749 §4.1.2.1)

it('refuses an authorization request without PKCE S256 as JSON, never a redirect', function (array $overrides, string $error): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();

    $response = $this->actingAs($this->createUser())->get($this->authorizeUrl($client, $overrides));

    $response->assertStatus(400)
        ->assertHeaderMissing('Location')
        ->assertJsonPath('error', $error);

    expect(session()->has('authRequest'))->toBeFalse();
})->with([
    'plain method' => [['code_challenge_method' => 'plain'], 'invalid_request'],
    'missing method' => [['code_challenge_method' => null], 'invalid_request'],
    'lower-case method' => [['code_challenge_method' => 's256'], 'invalid_request'],
    'missing challenge' => [['code_challenge' => null], 'invalid_request'],
    'empty challenge' => [['code_challenge' => ''], 'invalid_request'],
    'implicit response type' => [['response_type' => 'token'], 'unsupported_response_type'],
    'missing response type' => [['response_type' => null], 'unsupported_response_type'],
    'missing resource' => [['resource' => null], 'invalid_target'],
    'other resource' => [['resource' => 'https://evil.example/mcp'], 'invalid_target'],
    'resource prefix' => [['resource' => 'https://mcp-oauth.test/mc'], 'invalid_target'],
    'array state' => [['state' => ['a', 'b']], 'invalid_request'],
    'array redirect uri' => [['redirect_uri' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI]], 'invalid_request'],
    'array challenge' => [['code_challenge' => [AuthorizeFlowTestCase::CODE_CHALLENGE]], 'invalid_request'],
    'array challenge method' => [['code_challenge_method' => ['S256']], 'invalid_request'],
    'array response type' => [['response_type' => ['code']], 'unsupported_response_type'],
    'array client id' => [['client_id' => ['x']], 'invalid_client'],
]);

it('names the failed check in error_description', function (array $overrides, string $description): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();

    $this->actingAs($this->createUser())
        ->get($this->authorizeUrl($client, $overrides))
        ->assertStatus(400)
        ->assertJsonPath('error_description', $description);
})->with([
    'pkce' => [['code_challenge_method' => 'plain'], 'PKCE with code_challenge_method S256 is required.'],
    'response type' => [['response_type' => 'token'], 'Only response_type=code is supported.'],
    'resource' => [['resource' => null], 'The resource parameter is required and must name this MCP endpoint.'],
    'client' => [['client_id' => 'not-a-uuid'], 'The client is unknown, revoked or blocked on this server.'],
    'redirect' => [['redirect_uri' => 'https://evil.example/cb'], 'The redirect_uri is not registered for this client.'],
]);

it('never queries the clients table for a client_id that is not a UUID', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    DB::enableQueryLog();

    $this->actingAs($this->createUser())
        ->get($this->authorizeUrl($client, ['client_id' => 'not-a-uuid']))
        ->assertStatus(400);

    $clientQueries = array_filter(DB::getQueryLog(), static fn (array $query): bool => str_contains($query['query'], 'oauth_clients'));

    expect($clientQueries)->toBe([]);
});

it('refuses unknown, malformed and revoked clients as JSON', function (string $clientId): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $revokedClient = $this->createClient(isRevoked: true);
    $clientId = $clientId === 'revoked' ? (string) $revokedClient->getKey() : $clientId;

    $this->actingAs($this->createUser())
        ->get('/oauth/authorize?'.http_build_query(array_merge(
            $this->authorizeQuery($revokedClient),
            ['client_id' => $clientId],
        )))
        ->assertStatus(400)
        ->assertHeaderMissing('Location')
        ->assertJsonPath('error', 'invalid_client');
})->with([
    'unknown uuid' => ['0193b6a4-7a1e-7000-8000-000000000000'],
    'not a uuid' => ['not-a-uuid'],
    'empty' => [''],
    'revoked' => ['revoked'],
]);

it('refuses as JSON a Passport client the package did not register', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    // A product's own authorization_code client, or a client from before DCR wrote its row.
    OAuthClientMetadata::query()->where('client_id', $client->getKey())->delete();

    $this->actingAs($this->createUser())
        ->get($this->authorizeUrl($client))
        ->assertStatus(400)
        ->assertHeaderMissing('Location')
        ->assertJsonPath('error', 'invalid_client');
});

it('refuses a client with a blocked redirect host as JSON', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    OAuthBlockedRedirectHost::query()->create(['host' => 'app.example', 'match_mode' => 'host_and_subdomains']);

    $this->actingAs($this->createUser())
        ->get($this->authorizeUrl($client))
        ->assertStatus(400)
        ->assertHeaderMissing('Location')
        ->assertJsonPath('error', 'invalid_client');
});

it('refuses authorization for a stored redirect host that embeds IPv4 (S23a)', function (string $host): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient([
        AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI,
        'https://'.$host.'/callback',
    ]);

    $this->actingAs($this->createUser())->get($this->authorizeUrl($client))
        ->assertBadRequest()
        ->assertJsonPath('error', 'invalid_client')
        ->assertHeaderMissing('Location');
})->with('redirect hosts with embedded IPv4');

it('never redirects to a redirect_uri that does not match the registration', function (string $redirectUri, array $registeredUris): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient($registeredUris);

    // prompt=none would make league redirect an error to the redirect URI.
    $response = $this->get($this->authorizeUrl($client, ['redirect_uri' => $redirectUri, 'prompt' => 'none']));

    $response->assertStatus(400)
        ->assertHeaderMissing('Location')
        ->assertJsonPath('error', 'invalid_request');
})->with([
    'other host' => ['https://evil.example/callback', ['https://app.example/callback']],
    'other path' => ['https://app.example/other', ['https://app.example/callback']],
    'trailing slash' => ['https://app.example/callback/', ['https://app.example/callback']],
    'extra query' => ['https://app.example/callback?next=evil', ['https://app.example/callback']],
    'other port' => ['https://app.example:8443/callback', ['https://app.example/callback']],
    'loopback host' => ['http://127.0.0.1:9999/callback', ['http://localhost:8080/callback']],
    'loopback path' => ['http://localhost:9999/other', ['http://localhost:8080/callback']],
    'loopback scheme' => ['https://localhost:9999/callback', ['http://localhost:8080/callback']],
    'loopback query' => ['http://localhost:9999/callback?value=2', ['http://localhost:8080/callback?value=1']],
    'fragment' => ['https://app.example/callback#x', ['https://app.example/callback']],
    'http instead of https' => ['http://app.example/callback', ['https://app.example/callback']],
    'missing with two registered' => ['', ['https://app.example/a', 'https://app.example/b']],
]);

it('accepts a different port on a DCR loopback redirect', function (string $host): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    config()->set('mcp.redirect_domains', ['*']);
    $registration = $this->postJson('/oauth/register', [
        'client_name' => 'Native client',
        'redirect_uris' => ["http://{$host}:8080/callback"],
    ])->assertCreated();
    $client = Passport::client()->newQuery()->findOrFail($registration->json('client_id'));

    $this->actingAs($this->createUser())
        ->get($this->authorizeUrl($client, ['redirect_uri' => "http://{$host}:9999/callback"]), INERTIA_HEADERS)
        ->assertOk()
        ->assertJsonPath('props.client.isRedirectLoopback', true);
})->with(['localhost', '127.0.0.1', '[::1]']);

it('rechecks a League client with a single string redirect in the authorization code grant', function (): void {
    $this->enableOAuth();
    $registeredUri = 'http://localhost:8080/callback';
    $client = $this->createClient([$registeredUri]);
    $clientEntity = Mockery::mock(ClientEntityInterface::class);
    $clientEntity->shouldReceive('getRedirectUri')->twice()->andReturn($registeredUri);
    $this->mock(PassportClientRepository::class)->shouldReceive('getClientEntity')->twice()
        ->with($client->getKey())->andReturn($clientEntity);

    $server = app(AuthorizationServer::class);
    $redirectUri = 'http://localhost:50074/callback';
    $request = new ServerRequest('GET', '/oauth/authorize');
    $authorizedRequest = $server->validateAuthorizationRequest($request->withQueryParams(
        $this->authorizeQuery($client, ['redirect_uri' => $redirectUri]),
    ));
    expect($authorizedRequest->getRedirectUri())->toBe($redirectUri);

    $invalidRequest = $request->withQueryParams(
        $this->authorizeQuery($client, ['redirect_uri' => 'http://localhost:50074/different']),
    );
    $refusal = null;
    $server->getEmitter()->subscribeTo(RequestEvent::CLIENT_AUTHENTICATION_FAILED, function (RequestEvent $event) use (&$refusal): void {
        $refusal = $event;
    });

    expect(fn () => $server->validateAuthorizationRequest($invalidRequest))->toThrow(OAuthServerException::class, 'Client authentication failed')
        ->and($refusal?->getRequest())->toBe($invalidRequest);
});

it('keeps product scopes out of Passport and allows the default wire scope', function (?string $scope): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();

    $props = renderConsentPage($this, $this->createUser(), $client, ['scope' => $scope]);

    $pendingRequest = unserialize((string) base64_decode((string) $this->pendingAuthorizationRecord()['authRequest']));
    $scopeIdentifiers = array_map(
        static fn ($bridgeScope): string => $bridgeScope->getIdentifier(),
        $pendingRequest->getScopes(),
    );

    expect($scopeIdentifiers)->toBe(['mcp:use']);
})->with([
    'product scopes around the wire scope' => ['mcp:read mcp:use admin'],
    'one product scope' => ['mcp:read'],
    'omitted scope' => [null],
    'empty scope' => [''],
]);

it('passes a dense list of distinct product scope tokens to consent', function (?string $scope, array $expected): void {
    $this->enableOAuth();
    $request = Request::create($this->authorizeUrl($this->createClient(), ['scope' => $scope]));

    $response = app(ValidateAuthorizationRequestMiddleware::class)->handle($request, static fn () => response()->noContent());

    expect($response->getStatusCode())->toBe(204)
        ->and($request->attributes->get(ClientInfoData::REQUESTED_PRODUCT_SCOPES_ATTRIBUTE))->toBe($expected);
})->with([
    'omitted scope' => [null, []],
    'repeated product and empty tokens around the wire scope' => ['mcp:use  mcp:read mcp:read offline_access ', ['mcp:read', 'offline_access']],
]);

it('drops unrecognized scope tokens without restricting the offered choices', function (string $scope): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $props = renderConsentPage($this, $this->createUser(), $this->createClient(), ['scope' => $scope]);

    expect($props['requestedProductScopes'])->toBe([])
        ->and(array_column($props['options']['scopes'], 'value'))->toBe(['mcp:read', 'mcp:write', 'admin']);

    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertRedirect();
    expect(OAuthConsentRecord::query()->sole()->requested_scopes)->toBe(['mcp:use']);
})->with(['mcp:use offline_access', 'openid profile unknown:read']);

it('refuses ambiguous scope parameters before showing consent', function (string $scope): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();

    $this->actingAs($this->createUser())
        ->get($this->authorizeUrl($client, ['scope' => null]).$scope)
        ->assertBadRequest()
        ->assertJsonPath('error', 'invalid_scope')
        ->assertHeaderMissing('Location');

    expect(session()->has('authToken'))->toBeFalse();
})->with([
    'repeated scope field' => ['&scope=mcp%3Ause&scope=mcp%3Aread'],
    'array scope field' => ['&scope%5B%5D=mcp%3Aread'],
]);

// --- Login and the consent page ----------------------------------------------

it('sends a guest to the login page and keeps the full authorize URL as intended', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $requestedScope = ['scope' => 'mcp:use mcp:read'];
    $authorizeUrl = $this->authorizeUrl($client, $requestedScope);

    $this->get($authorizeUrl)->assertRedirect('/login');

    $intendedUrl = (string) session('url.intended');

    expect($intendedUrl)->toStartWith(url('/oauth/authorize').'?')
        ->and(queryOfLocation($intendedUrl))->toEqualCanonicalizing($this->authorizeQuery($client, $requestedScope));
});

it('renders the consent page with the client as self-asserted, the return host and the options', function (): void {
    $consentProvider = $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient(['https://app.example/callback', 'https://other.example/cb']);

    $response = $this->actingAs($this->createUser())
        ->get($this->authorizeUrl($client), INERTIA_HEADERS);

    $response->assertOk()
        ->assertHeader('X-Frame-Options', 'DENY')
        ->assertJsonPath('component', 'oauth/authorize')
        ->assertJsonPath('props.client.id', (string) $client->getKey())
        ->assertJsonPath('props.client.name', 'Cursor')
        ->assertJsonPath('props.client.redirectHost', 'app.example')
        ->assertJsonPath('props.client.isNameSelfAsserted', true)
        ->assertJsonPath('props.authToken', session('authToken'))
        ->assertJsonPath('props.options.scopes.0', ['value' => 'mcp:read', 'label' => 'Read through MCP', 'isGrantable' => true, 'description' => null])
        ->assertJsonPath('props.options.scopes.2.isGrantable', false)
        ->assertJsonPath('props.options.roles.0.value', 'editor')
        ->assertJsonPath('props.options.resources.1.value', 'events')
        ->assertJsonPath('props.options.organisations', [])
        ->assertJsonPath('props.options.isResourceSelectionRequired', true)
        ->assertJsonPath('props.options.canGrant', true)
        ->assertJsonPath('props.options.notices', []);

    expect($response->headers->all('content-security-policy'))->toBe(["frame-ancestors 'none'"])
        ->and($consentProvider->askedClients[0]->redirectUris)->toBe(['https://app.example/callback', 'https://other.example/cb'])
        ->and($consentProvider->askedClients[0]->redirectHost)->toBe('app.example');
});

it('shows the only registered host when the request omits redirect_uri', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient(['https://solo.example/cb']);

    $props = renderConsentPage($this, $this->createUser(), $client, ['redirect_uri' => null]);

    expect($props['client']['redirectHost'])->toBe('solo.example');
});

it('asks for consent every time, even right after an approval', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $user = $this->createUser();

    $props = renderConsentPage($this, $user, $client);
    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertRedirect();

    renderConsentPage($this, $user, $client);
});

it('gives Inertia nothing to load with a second GET of the authorization endpoint', function (array $headers): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    View::addLocation(__DIR__.'/../Fixtures/views');
    // A product registers Inertia's provider, which makes these singletons.
    $this->app->singleton(ResponseFactory::class);
    $this->app->singleton(SsrState::class);
    $nestedProvider = new class implements ProvidesInertiaProperties
    {
        public function toInertiaProperties(RenderContext $context): array
        {
            return ['team' => Inertia::defer(static fn (): array => ['name' => 'ops'], 'team')];
        }
    };
    // As a product's HandleInertiaRequests middleware shares them on each request.
    Event::listen(RouteMatched::class, static fn () => Inertia::share([
        'locale' => 'en',
        'notifications' => Inertia::defer(static fn (): array => ['unread' => 1]),
        'review' => Inertia::optional(static fn (): array => ['open' => 1]),
        'feed' => Inertia::scroll(static fn (): array => ['data' => []])->defer(),
        'nested' => ['inbox' => Inertia::defer(static fn (): array => ['unread' => 2], 'inbox')],
        'later' => static fn () => Inertia::defer(static fn (): array => ['unread' => 3], 'later'),
        $nestedProvider,
        // Live props arrived after inertia-laravel 3.0, the lowest supported release.
        ...(interface_exists(SupportsLiveUpdates::class)
            ? ['presence' => Inertia::always(static fn (): array => ['online' => 1])->live('presence.updated', 'presence')]
            : []),
    ]));

    $response = $this->actingAs($this->createUser())
        ->get($this->authorizeUrl($this->createClient()), $headers)
        ->assertOk();
    $page = $response->json();

    if ($headers === []) {
        expect($page['state'])->toBe($page['view']);
        $page = $page['view'];
    }

    expect($page['props']['locale'])->toBe('en')
        ->and($page)->not->toHaveKeys(['deferredProps', 'liveProps', 'props.notifications', 'props.feed', 'props.later', 'props.team', 'props.nested.inbox']);

    $this->post('/oauth/authorize', validApproval($page['props']['authToken']))->assertRedirect();
})->with([
    'Inertia visit' => [INERTIA_HEADERS],
    'first page load' => [[]],
]);

it('shows a browser the product error page for a refused authorization request, never JSON', function (array $overrides): void {
    $this->withExceptionHandling();
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $url = $this->authorizeUrl($this->createClient(), $overrides);
    $navigation = ['Sec-Fetch-Dest' => 'document', 'Sec-Fetch-Mode' => 'navigate'];

    // An Inertia visit, or the reload a page's deferred props send, is sent
    // to a full page load of the same URL.
    $this->actingAs($this->createUser())
        ->get($url, INERTIA_HEADERS)
        ->assertHeader('X-Inertia-Location', $url)
        ->assertHeader('Cache-Control', 'no-store, private')
        ->assertHeaderMissing('Location')
        ->assertNoContent(409);
    $this->get('/oauth/authorize', INERTIA_HEADERS + ['X-Inertia-Partial-Data' => 'notifications'])
        ->assertStatus(409)
        ->assertHeader('X-Inertia-Location', '/oauth/authorize');

    // That page load is a document navigation.
    $this->get($url, $navigation)
        ->assertStatus(400)
        ->assertHeader('Content-Type', 'text/html; charset=utf-8')
        ->assertHeader('Cache-Control', 'no-store, private')
        ->assertHeaderMissing('Location');

    // Anything else keeps the RFC 6749 §5.2-shaped body.
    $this->get($url, ['Sec-Fetch-Dest' => 'empty'])->assertStatus(400)->assertJsonStructure(['error', 'error_description']);
})->with([
    'response type' => [['response_type' => 'token']],
    'scope' => [['scope' => ['mcp', 'mcp']]],
]);

it('answers prompt=none with consent_required on the registered URI, keeping state and adding iss', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['user' => $user] = $this->obtainAuthorizationCode($client);

    $response = $this->actingAs($user)->get($this->authorizeUrl($client, ['prompt' => 'none']));

    $location = (string) $response->headers->get('Location');
    $parameters = queryOfLocation($location);

    expect($location)->toStartWith(AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI.'?')
        ->and($parameters['error'])->toBe('consent_required')
        ->and($parameters['state'])->toBe('state-1234')
        ->and($parameters['iss'])->toBe('https://mcp-oauth.test');
});

it('answers prompt=none locally for a client the user has not approved', function (string $viewer, string $prompt): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['user' => $approver] = $this->obtainAuthorizationCode($client);

    if ($viewer === 'other user') {
        $this->actingAs($this->createUser());
    }

    if ($viewer === 'revoked grant') {
        GrantBindingsService::retire(GrantBindingsService::query()->where('client_id', $client->getKey()));
        $this->actingAs($approver);
    }

    if ($viewer === 'other client') {
        $client = $this->createClient();
        $this->actingAs($approver);
    }

    $this->get($this->authorizeUrl($client, ['prompt' => $prompt]))
        ->assertStatus(400)
        ->assertHeaderMissing('Location')
        ->assertJsonPath('error', 'interaction_required');
})->with(['guest', 'other user', 'revoked grant', 'other client'])->with(['none', "none\t consent"]);

it('throttles the authorization endpoint with mcp-oauth-authorize', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    RateLimiter::for('mcp-oauth-authorize', static fn (Request $request): Limit => Limit::perMinute(2)->by('authorize'));

    $this->get($this->authorizeUrl($client))->assertRedirect('/login');
    $this->get($this->authorizeUrl($client))->assertRedirect('/login');
    $this->get($this->authorizeUrl($client))->assertStatus(429);
});

// --- Approve -----------------------------------------------------------------

it('offers only explicitly requested product scopes and approves a narrower selection', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client, ['scope' => 'mcp:use offline_access mcp:read admin unknown:read']);

    expect(array_keys($props['options']['scopes']))->toBe([0, 1])
        ->and(array_column($props['options']['scopes'], 'value'))->toBe(['mcp:read', 'admin'])
        ->and(array_column($props['options']['scopes'], 'isGrantable'))->toBe([true, false])
        ->and($props['requestedProductScopes'])->toBe(['mcp:read', 'admin']);

    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertRedirect();

    expect($this->grantStore()->replacedDecisions[0]->scopes)->toBe(['mcp:read'])
        ->and(OAuthConsentRecord::query()->sole()->requested_scopes)->toBe(['mcp:use', 'mcp:read', 'admin']);
});

it('does not offer read access to an unrelated resource', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $props = renderConsentPage($this, $this->createUser(), $this->createClient(), ['scope' => 'mcp:use admin']);

    expect(array_keys($props['options']['scopes']))->toBe([0])
        ->and(array_column($props['options']['scopes'], 'value'))->toBe(['admin']);
});

it('lets the user reduce a requested write level to read', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client, ['scope' => 'mcp:use mcp:write']);

    expect(array_column($props['options']['scopes'], 'value'))->toBe(['mcp:read', 'mcp:write']);

    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertRedirect();
    expect($this->grantStore()->replacedDecisions[0]->scopes)->toBe(['mcp:read']);
});

it('previews only a live pending approval and leaves consent available for the user to decide', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register(ConsentTestPreviewController::class);
    $client = $this->createClient();
    $previewUrl = '/oauth/authorize/effective-access?'.http_build_query(['role' => 'editor', 'resources' => ['news']]);

    $this->getJson($previewUrl)->assertUnauthorized();
    $user = $this->createUser();
    $this->actingAs($user)->getJson($previewUrl)->assertForbidden();

    $props = renderConsentPage($this, $user, $client, ['scope' => 'mcp:use mcp:read']);
    $this->getJson($previewUrl.'&scopes%5B%5D=mcp%3Awrite')->assertUnprocessable();
    $this->getJson($previewUrl.'&scopes%5B%5D=mcp%3Aread')->assertOk()->assertJsonPath('scopes', ['mcp:read']);

    expect(McpOAuthRoutes::foreignPassportRouteNames())->toBe([])
        ->and($this->grantStore()->replacedDecisions)->toBe([])
        ->and(OAuthConsentRecord::query()->exists())->toBeFalse();

    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertRedirect();
});

it('throttles consent previews independently of authorization and approval', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register(ConsentTestPreviewController::class);
    RateLimiter::for('mcp-oauth-authorize', static fn (Request $request): Limit => Limit::perMinute(2)->by('authorize'));
    $props = renderConsentPage($this, $this->createUser(), $this->createClient(), ['scope' => 'mcp:use mcp:read']);
    $previewUrl = '/oauth/authorize/effective-access?'.http_build_query(['role' => 'editor', 'resources' => ['news'], 'scopes' => ['mcp:read']]);
    $previewLimit = (int) config('mcp-oauth.authorize_requests_per_minute');

    for ($index = 0; $index < $previewLimit; $index++) {
        $this->getJson($previewUrl)->assertOk();
    }

    $this->getJson($previewUrl)->assertTooManyRequests()->assertHeader('Retry-After');
    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertRedirect();
});

it('refuses approval scopes outside the pending request or the current grantable options', function (string $scope): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client, ['scope' => 'mcp:use mcp:read admin']);

    $this->postJson('/oauth/authorize', validApproval($props['authToken'], ['scopes' => [$scope]]))
        ->assertUnprocessable()
        ->assertJsonValidationErrors(['scopes.0']);

    expect($this->grantStore()->replacedDecisions)->toBe([])
        ->and(OAuthConsentRecord::query()->exists())->toBeFalse();
})->with(['mcp:write', 'admin', 'unknown:read']);

it('writes only ciphertext of the pending request and its form token to the cache', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $user = $this->createUser();
    $pendingKey = PendingAuthorizationRequestService::pendingKey((string) $user->getKey());
    // A backend sees the written value: SQL bindings (in a failed write's error report) and cache events carry it.
    $writtenValues = [];
    Event::listen(KeyWritten::class, static function (KeyWritten $event) use ($pendingKey, &$writtenValues): void {
        if ($event->key === $pendingKey) {
            $writtenValues[] = $event->value;
        }
    });

    $props = renderConsentPage($this, $user, $this->createClient());

    expect($writtenValues)->toHaveCount(1)->and($writtenValues[0])->toBeString();
    $decrypted = Crypt::decryptString($writtenValues[0]);

    foreach (['state-1234', AuthorizeFlowTestCase::CODE_CHALLENGE, AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI, $props['authToken']] as $sensitive) {
        expect($writtenValues[0])->not->toContain($sensitive)
            ->and($writtenValues[0])->not->toContain(base64_encode($sensitive));
    }

    // The form token is stored only as its hash; the request itself only inside the ciphertext.
    expect($decrypted)->not->toContain($props['authToken'])
        ->toContain(hash('sha256', $props['authToken']))
        ->and(base64_decode((string) json_decode($decrypted, true)[hash('sha256', $props['authToken'])]['authRequest']))->toContain('state-1234');
});

it('keys the pending requests by a hash of the user identifier', function (): void {
    expect(PendingAuthorizationRequestService::pendingKey('42'))->toBe('mcp-oauth:v1:pending-authorization:'.hash('sha256', '42'));
    expect(PendingAuthorizationRequestService::pendingLockKey('42'))->toBe('mcp-oauth:v1:pending-authorization-lock:'.hash('sha256', '42'));
    expect(PendingAuthorizationRequestService::lifecycleKey('42'))->toBe('mcp-oauth:grant-lifecycle-version:v1:'.hash('sha256', '42'));
});

it('keeps the newest ten pending consent pages of a user', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $user = $this->createUser();
    $client = $this->createClient();
    $authTokens = array_map(fn (): string => renderConsentPage($this, $user, $client)['authToken'], range(1, 11));

    expect(array_keys($this->pendingAuthorizations()))
        ->toBe(array_map(static fn (string $authToken): string => hash('sha256', $authToken), array_slice($authTokens, 1)));
});

it('expires each pending consent page ten minutes after it rendered, not with the newest', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $user = $this->createUser();
    $client = $this->createClient();
    $this->freezeSecond();
    $firstToken = renderConsentPage($this, $user, $client)['authToken'];
    $this->travel(1)->minutes();
    $secondToken = renderConsentPage($this, $user, $client)['authToken'];
    $this->travel(9)->minutes();

    // The first page, in its own browser, is exactly ten minutes old.
    session()->put('authToken', $firstToken);
    $this->post('/oauth/authorize', validApproval($firstToken))->assertStatus(403);

    // The cache entry lives as long as its newest page.
    session()->put('authToken', $secondToken);
    $this->post('/oauth/authorize', validApproval($secondToken))->assertRedirect();
});

it('keeps an erasure from being undone by a page update already in flight', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $user = $this->createUser();
    $client = $this->createClient();
    // An array store that can run the eraser right after a page update has read the entry.
    $store = new class extends ArrayStore
    {
        public ?Closure $afterRead = null;

        public function get($key): mixed
        {
            $value = parent::get($key);

            if ($this->afterRead !== null) {
                ($this->afterRead)($key);
            }

            return $value;
        }
    };
    $cache = new Repository($store);
    app()->instance('cache.store', $cache);
    $pendingKey = PendingAuthorizationRequestService::pendingKey((string) $user->getKey());
    renderConsentPage($this, $user, $client);
    $authToken = renderConsentPage($this, $user, $client)['authToken'];

    $this->freezeTime();
    Sleep::fake();
    Sleep::syncWithCarbon();
    $reads = 0;
    $isErasedInFlight = false;
    $waitedMilliseconds = null;
    // Approval reads the entry twice: to check the page, then to forget it after the decision.
    $store->afterRead = function (string $key) use ($store, $pendingKey, $user, &$reads, &$isErasedInFlight, &$waitedMilliseconds): void {
        if ($key !== $pendingKey || ++$reads < 2) {
            return;
        }

        $store->afterRead = null;
        $startedAt = now();

        try {
            app(McpOAuthEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), McpOAuthEraser::DELETE);
            $isErasedInFlight = true;
        } catch (LockTimeoutException) {
            $waitedMilliseconds = (int) $startedAt->diffInMilliseconds(now());
        }
    };

    $this->post('/oauth/authorize', validApproval($authToken))->assertRedirect();

    // An erasure inside the update's read and write would let the update write the other page back.
    expect($isErasedInFlight)->toBeFalse()
        // It waits for the user's lock (10 seconds, polled every 250 ms) instead.
        ->and($waitedMilliseconds)->toBe(9_750)
        ->and($cache->has($pendingKey))->toBeTrue();

    app(PendingAuthorizationRequestService::class)->forgetFor((string) $user->getKey());

    expect($cache->has($pendingKey))->toBeFalse();
});

it('leaves a render that writes after the erasure only an unusable entry that expires within ten minutes', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $user = $this->createUser();
    $client = $this->createClient();
    $provider = app(ConsentProviderContract::class);
    // The erasure runs while the render resolves its options, after its user was authenticated.
    app()->instance(ConsentProviderContract::class, new class($provider, $user) implements ConsentProviderContract
    {
        public function __construct(private readonly ConsentProviderContract $provider, private readonly TestUser $user) {}

        public function options(Request $request, Authenticatable $user, ClientInfoData $client): ConsentOptionsData
        {
            app(McpOAuthEraser::class)->erase((string) $this->user->getKey(), (string) Str::uuid(), McpOAuthEraser::DELETE);

            return $this->provider->options($request, $user, $client);
        }

        public function validate(Request $request, Authenticatable $user, ConsentDecisionData $decision): void
        {
            $this->provider->validate($request, $user, $decision);
        }
    });
    $this->freezeSecond();
    $pendingKey = PendingAuthorizationRequestService::pendingKey((string) $user->getKey());
    $authToken = renderConsentPage($this, $user, $client)['authToken'];
    // The product deletes the user after the eraser returns.
    TestUser::query()->whereKey($user->getKey())->delete();

    $this->post('/oauth/authorize', validApproval($authToken))->assertForbidden();
    $this->travel(10)->minutes();

    expect(Cache::has($pendingKey))->toBeFalse();
});

it('leaves a page written back by an update whose lock lease ran out unusable and expiring within ten minutes', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $user = $this->createUser();
    $client = $this->createClient();
    $store = new class extends ArrayStore
    {
        public ?Closure $afterRead = null;

        public function get($key): mixed
        {
            $value = parent::get($key);

            if ($this->afterRead !== null) {
                ($this->afterRead)($key);
            }

            return $value;
        }
    };
    $cache = new Repository($store);
    app()->instance('cache.store', $cache);
    $this->freezeSecond();
    $pendingKey = PendingAuthorizationRequestService::pendingKey((string) $user->getKey());
    $firstToken = renderConsentPage($this, $user, $client)['authToken'];
    $secondToken = renderConsentPage($this, $user, $client)['authToken'];
    $reads = 0;
    // The approval's forget step has read both pages; its lease then expires and the erasure completes.
    $store->afterRead = function (string $key) use ($store, $pendingKey, $user, &$reads): void {
        if ($key !== $pendingKey || ++$reads < 2) {
            return;
        }

        $store->afterRead = null;
        $store->locks = [];
        app(McpOAuthEraser::class)->erase((string) $user->getKey(), (string) Str::uuid(), McpOAuthEraser::DELETE);
    };

    $this->post('/oauth/authorize', validApproval($secondToken))->assertRedirect();
    TestUser::query()->whereKey($user->getKey())->delete();

    // The stale writer put the first page back as ciphertext; no read uses it once the user is gone.
    expect($cache->has($pendingKey))->toBeTrue();
    session()->put('authToken', $firstToken);
    $this->post('/oauth/authorize', validApproval($firstToken))->assertForbidden();
    $this->travel(10)->minutes();

    expect($cache->has($pendingKey))->toBeFalse();
});

it('refuses a cache store without locks for pending requests', function (): void {
    app()->instance('cache.store', new Repository(new ApcStore(new ApcWrapper)));

    expect(fn () => app(PendingAuthorizationRequestService::class)->forgetFor('42'))
        ->toThrow(LogicException::class, 'MCP OAuth needs a cache store with atomic locks for pending consent requests.');
    expect(fn () => app(PendingAuthorizationRequestService::class)->duringGrantLifecycle('42', static fn (): bool => true))
        ->toThrow(LogicException::class, 'MCP OAuth needs a cache store with atomic locks for consent and account revocation.');
});

it('reports a failed cache write with ciphertext only', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    // The database store sends the value as an SQL binding, which the QueryException message shows.
    Schema::create('failing_cache', static function (Blueprint $table): void {
        $table->string('key')->primary();
        $table->integer('expiration');
    });
    Schema::create('failing_cache_locks', static function (Blueprint $table): void {
        $table->string('key')->primary();
        $table->string('owner');
        $table->integer('expiration');
    });
    config(['cache.stores.failing' => ['driver' => 'database', 'table' => 'failing_cache', 'lock_table' => 'failing_cache_locks', 'connection' => null]]);
    app()->when(PendingAuthorizationRequestService::class)->needs(CacheRepository::class)->give(static fn () => Cache::store('failing'));
    $this->withoutExceptionHandling();

    try {
        $this->actingAs($this->createUser())->get(authorizeUrlFor($this, $this->createClient()), INERTIA_HEADERS);
        $this->fail('The cache write should have failed.');
    } catch (QueryException $exception) {
        expect($exception->getMessage())->toContain('failing_cache')
            ->toContain('eyJpdiI6')
            ->not->toContain('state-1234')
            ->not->toContain(AuthorizeFlowTestCase::CODE_CHALLENGE)
            ->not->toContain(AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI)
            ->not->toContain((string) session('authToken'));
    }
});

it('forgets the pending request when the user logs out', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $user = $this->createUser();
    renderConsentPage($this, $user, $this->createClient());
    $pendingKey = PendingAuthorizationRequestService::pendingKey((string) $user->getKey());

    expect(Cache::has($pendingKey))->toBeTrue();

    auth()->guard('web')->logout();

    expect(Cache::has($pendingKey))->toBeFalse();
});

it('approves: narrowed grant, consent record, event, then the code with state and iss', function (): void {
    Event::fake([McpConsentApprovedEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $user = $this->createUser();
    $props = renderConsentPage($this, $user, $client, ['scope' => 'mcp:use']);

    $response = $this->post('/oauth/authorize', validApproval($props['authToken'], [
        'scopes' => ['mcp:read', 'mcp:write'],
        'resources' => ['news', 'events'],
    ]), ['User-Agent' => 'ConsentTest/1.0']);

    $location = (string) $response->headers->get('Location');
    $parameters = queryOfLocation($location);

    expect($response->getStatusCode())->toBe(302)
        ->and($location)->toStartWith(AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI.'?')
        ->and($parameters['code'])->not->toBe('')
        ->and($parameters['state'])->toBe('state-1234')
        ->and($parameters['iss'])->toBe('https://mcp-oauth.test')
        ->and($this->hasPendingAuthorization($props['authToken']))->toBeFalse()
        ->and(session()->has('authToken'))->toBeFalse();

    $decision = $this->grantStore()->replacedDecisions[0];
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());

    expect($decision)->toEqual(new ConsentDecisionData(
        clientId: (string) $client->getKey(),
        userIdentifier: (string) $user->getKey(),
        redirectUri: AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI,
        scopes: ['mcp:read', 'mcp:write'],
        role: 'editor',
        resources: ['news', 'events'],
        hasAllResources: false,
        resource: AuthorizeFlowTestCase::RESOURCE,
        locale: app()->getLocale(),
    ))->and($grant)->not->toBeNull();

    $authCode = DB::table('oauth_auth_codes')->sole();

    expect(json_decode((string) $authCode->scopes, true))->toBe(['mcp:use'])
        ->and((string) $authCode->user_id)->toBe((string) $user->getKey());

    $consentRecord = OAuthConsentRecord::query()->sole();

    expect($consentRecord->decision)->toBe('approved')
        ->and($consentRecord->client_id)->toBe((string) $client->getKey())
        ->and($consentRecord->user_identifier)->toBe((string) $user->getKey())
        ->and($consentRecord->grant_id)->toBe($grant->id)
        ->and($consentRecord->redirect_uri)->toBe(AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI)
        ->and($consentRecord->redirect_host)->toBe('app.example')
        ->and($consentRecord->resource)->toBe('https://mcp-oauth.test/mcp')
        ->and($consentRecord->requested_scopes)->toBe(['mcp:use'])
        ->and($consentRecord->granted_scopes)->toBe(['mcp:read', 'mcp:write'])
        ->and($consentRecord->role)->toBe('editor')
        ->and($consentRecord->resources)->toBe(['news', 'events'])
        ->and($consentRecord->all_resources)->toBeFalse()
        ->and($consentRecord->attributes)->toBe([])
        ->and($consentRecord->locale)->toBe('en')
        ->and($consentRecord->ip_address)->toBe('127.0.0.1')
        ->and($consentRecord->user_agent)->toBe('ConsentTest/1.0')
        ->and($consentRecord->retention_until)->toBeNull();

    Event::assertDispatched(McpConsentApprovedEvent::class, static function (McpConsentApprovedEvent $event) use ($client, $user, $grant): bool {
        return $event->clientId === (string) $client->getKey()
            && $event->userIdentifier === hash_hmac('sha256', 'mcp-oauth:access-token-subject:'.((string) $user->getKey()), (string) config('app.key'))
            && $event->grantId === $grant->id
            && $event->redirectHost === 'app.example'
            && $event->scopes === ['mcp:read', 'mcp:write']
            && $event->resources === ['news', 'events'];
    });
});

it('approves with every resource only when the user says so explicitly', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);

    $this->post('/oauth/authorize', validApproval($props['authToken'], [
        'resources' => ['news'],
        'all_resources' => true,
    ]))->assertRedirect();

    $decision = $this->grantStore()->replacedDecisions[0];

    expect($decision->hasAllResources)->toBeTrue()
        ->and($decision->resources)->toBe([])
        ->and(OAuthConsentRecord::query()->sole()->all_resources)->toBeTrue();
});

it('leaves an Inertia approval with a full-page location to the client', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);

    $response = $this->post('/oauth/authorize', validApproval($props['authToken']), INERTIA_HEADERS);

    $response->assertStatus(409);
    expect((string) $response->headers->get('X-Inertia-Location'))->toStartWith(AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI.'?code=');
});

it('refuses an approval without the pending request it was rendered for', function (string $case): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $user = $this->createUser();
    $props = renderConsentPage($this, $user, $client);
    $authToken = $props['authToken'];

    if ($case === 'no pending request') {
        Cache::forget(PendingAuthorizationRequestService::pendingKey((string) $user->getKey()));
    }

    if ($case === 'wrong auth token') {
        $authToken = 'not-the-token';
    }

    if ($case === 'missing auth token') {
        $authToken = null;
    }

    if ($case === 'another user') {
        $this->actingAs($this->createUser());
    }

    if ($case === 'client revoked since') {
        $client->forceFill(['revoked' => true])->save();
    }

    if ($case === 'redirect host blocked since') {
        OAuthBlockedRedirectHost::query()->create(['host' => 'app.example', 'match_mode' => 'host_and_subdomains']);
    }

    if ($case === 'corrupt pending request') {
        $this->tamperPendingAuthorization(static fn (array $pending, string $page): array => array_replace($pending, [$page => [...$pending[$page], 'authRequest' => base64_encode(serialize(new ArrayObject))]]));
    }

    if ($case === 'pending request of a class outside the allowlist') {
        // Everything else is right: only the unserialize allowlist refuses it.
        $foreignRequest = new ForeignAuthorizationRequest;
        $foreignRequest->setUser(new User((string) $user->getKey()));
        $foreignRequest->setClient(new Laravel\Passport\Bridge\Client((string) $client->getKey(), 'Cursor', [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI]));
        $foreignRequest->setGrantTypeId('authorization_code');
        $this->tamperPendingAuthorization(static fn (array $pending, string $page): array => array_replace($pending, [$page => [...$pending[$page], 'authRequest' => base64_encode(serialize($foreignRequest))]]));
    }

    if ($case === 'pending request without a user') {
        $this->tamperPendingAuthorization(static fn (array $pending, string $page): array => array_replace($pending, [$page => [...$pending[$page], 'authRequest' => base64_encode(serialize(new AuthorizationRequest))]]));
    }

    $this->post('/oauth/authorize', validApproval((string) $authToken))
        ->assertStatus(403)
        ->assertHeaderMissing('Location');

    expect($this->hasPendingAuthorization($props['authToken']))->toBeFalse()
        ->and(session()->has('authToken'))->toBeFalse()
        ->and($this->grantStore()->replacedDecisions)->toBe([])
        ->and(OAuthConsentRecord::query()->count())->toBe(0)
        ->and(DB::table('oauth_auth_codes')->count())->toBe(0);
})->with([
    'no pending request',
    'wrong auth token',
    'missing auth token',
    'another user',
    'client revoked since',
    'redirect host blocked since',
    'corrupt pending request',
    'pending request without a user',
    'pending request of a class outside the allowlist',
]);

it('accepts explicit nulls for an optional resources list and the only organisation', function (): void {
    $organisation = (string) Str::uuid7();
    $defaultOptions = AuthorizeFlowTestCase::defaultConsentOptions();
    $this->enableOAuth(new ConsentOptionsData(
        scopes: $defaultOptions->scopes,
        roles: $defaultOptions->roles,
        resources: $defaultOptions->resources,
        isResourceSelectionRequired: true,
        canGrant: true,
        organisations: [new ConsentOptionData($organisation, 'Acme', isGrantable: true)],
    ));
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $user = $this->createUser();
    TestGrantCeiling::owner((string) $user->getKey(), $organisation);
    $props = renderConsentPage($this, $user, $client);

    // Inertia forms send unselected fields as null.
    $this->postJson('/oauth/authorize', [
        'auth_token' => $props['authToken'],
        'scopes' => ['mcp:read'],
        'role' => 'editor',
        'resources' => null,
        'all_resources' => true,
        'organisation' => null,
    ])->assertRedirect();

    $decision = $this->grantStore()->replacedDecisions[0];

    expect($decision->hasAllResources)->toBeTrue()
        ->and($decision->attributes)->toBe(['organisation' => $organisation]);
});

it('requires a UUID organisation and records it in lowercase', function (string $organisation, ?string $expectedOrganisationId): void {
    $defaultOptions = AuthorizeFlowTestCase::defaultConsentOptions();
    $this->enableOAuth(new ConsentOptionsData(
        scopes: $defaultOptions->scopes,
        roles: $defaultOptions->roles,
        resources: $defaultOptions->resources,
        isResourceSelectionRequired: false,
        canGrant: true,
        organisations: [new ConsentOptionData($organisation, 'Acme', isGrantable: true)],
    ));
    McpOAuthRoutes::register();
    $user = $this->createUser();
    TestGrantCeiling::owner((string) $user->getKey(), $expectedOrganisationId);
    $props = renderConsentPage($this, $user, $this->createClient());

    $response = $this->postJson('/oauth/authorize', [
        'auth_token' => $props['authToken'],
        'scopes' => ['mcp:read'],
        'role' => 'editor',
        'all_resources' => true,
    ]);

    if ($expectedOrganisationId === null) {
        $response->assertUnprocessable()->assertJsonValidationErrors(['organisation']);
        expect(OAuthConsentRecord::query()->exists())->toBeFalse();

        return;
    }

    $response->assertRedirect();
    expect(OAuthConsentRecord::query()->sole()->organisation_id)->toBe($expectedOrganisationId);
})->with([
    'a UUID, lowercased' => ['9F1C2E4A-0B7D-4E3A-9C55-2D6F8A1B3C4D', '9f1c2e4a-0b7d-4e3a-9c55-2d6f8a1b3c4d'],
    'a product key that is not a UUID' => ['acme', null],
]);

it('leaves organisation_id empty on a denial', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $props = renderConsentPage($this, $this->createUser(), $this->createClient());

    $this->delete('/oauth/authorize', ['auth_token' => $props['authToken']]);

    expect(OAuthConsentRecord::query()->sole()->organisation_id)->toBeNull();
});

it('records the only registered URI when the request omitted redirect_uri', function (string $method): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient(['https://solo.example/cb']);
    $props = renderConsentPage($this, $this->createUser(), $client, ['redirect_uri' => null]);

    $response = $this->call($method, '/oauth/authorize', validApproval($props['authToken']));

    expect((string) $response->headers->get('Location'))->toStartWith('https://solo.example/cb?')
        ->and(OAuthConsentRecord::query()->sole()->redirect_uri)->toBe('https://solo.example/cb');
})->with(['POST', 'DELETE']);

it('records and answers the redirect_uri the request named, not the first registered one', function (string $method): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient(['https://first.example/cb', 'https://second.example/cb']);
    $props = renderConsentPage($this, $this->createUser(), $client, ['redirect_uri' => 'https://second.example/cb']);

    expect($props['client']['redirectHost'])->toBe('second.example');

    $response = $this->call($method, '/oauth/authorize', validApproval($props['authToken']));

    $consentRecord = OAuthConsentRecord::query()->sole();

    expect((string) $response->headers->get('Location'))->toStartWith('https://second.example/cb?')
        ->and($consentRecord->redirect_uri)->toBe('https://second.example/cb')
        ->and($consentRecord->redirect_host)->toBe('second.example');
})->with(['POST', 'DELETE']);

it('stores at most 512 bytes of the user agent', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);

    $this->delete('/oauth/authorize', ['auth_token' => $props['authToken']], ['User-Agent' => str_repeat('a', 600)]);

    expect(OAuthConsentRecord::query()->sole()->user_agent)->toBe(str_repeat('a', 512));
});

it('stores the fleet request id as correlation_id only when it fits whole', function (mixed $requestId, ?string $expectedCorrelationId): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);

    if ($requestId !== null) {
        Context::add('request_id', $requestId);
    }

    $this->delete('/oauth/authorize', ['auth_token' => $props['authToken']]);

    expect(OAuthConsentRecord::query()->sole()->correlation_id)->toBe($expectedCorrelationId);
})->with([
    'a request id' => ['01JDQ5Y6J0-req', '01JDQ5Y6J0-req'],
    'the 128-character maximum' => [str_repeat('r', 128), str_repeat('r', 128)],
    'one character too long, never cut' => [str_repeat('r', 129), null],
    'an empty id' => ['', null],
    'a non-string context value' => [128, null],
    'no request id' => [null, null],
]);

it('consumes the pending request so an approval cannot be replayed', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);

    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertRedirect();
    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertStatus(403);

    expect(DB::table('oauth_auth_codes')->count())->toBe(1);
});

it('lets only one of two parallel decisions on one consent page through', function (string $method): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $user = $this->createUser();
    $props = renderConsentPage($this, $user, $this->createClient());
    // The other post has passed the pending check and has not saved the session yet.
    $inFlight = Request::create('/oauth/authorize', 'POST', ['auth_token' => $props['authToken']]);
    $inFlight->setLaravelSession(app('session')->driver());
    $inFlight->setUserResolver(static fn (): TestUser => $user);
    app(PendingAuthorizationRequestService::class)->claim($inFlight);

    $this->call($method, '/oauth/authorize', validApproval($props['authToken']))->assertStatus(403);

    expect(DB::table('oauth_auth_codes')->count())->toBe(0)
        ->and(OAuthConsentRecord::query()->count())->toBe(0)
        ->and($this->grantStore()->replacedDecisions)->toBe([]);
})->with(['approve' => 'POST', 'deny' => 'DELETE']);

it('keeps the pending request for a claimant that rolls back after a parallel decision lost', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $user = $this->createUser();
    $props = renderConsentPage($this, $user, $this->createClient());
    $inFlight = Request::create('/oauth/authorize', 'POST', ['auth_token' => $props['authToken']]);
    $inFlight->setLaravelSession(app('session')->driver());
    $inFlight->setUserResolver(static fn (): TestUser => $user);
    app(PendingAuthorizationRequestService::class)->claim($inFlight);

    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertStatus(403);
    // The claimant fails before recording anything and gives its claim back.
    app(PendingAuthorizationRequestService::class)->release($inFlight);

    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertRedirect();
    expect(OAuthConsentRecord::query()->count())->toBe(1);
});

it('keeps a committed decision consumed when a consent listener throws', function (string $method, string $event): void {
    $this->withExceptionHandling();
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $props = renderConsentPage($this, $this->createUser(), $this->createClient());
    Event::listen($event, static function (): never {
        throw new RuntimeException('A product listener failed.');
    });

    $this->call($method, '/oauth/authorize', validApproval($props['authToken']))->assertStatus(500);
    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertStatus(403);
    $this->delete('/oauth/authorize', ['auth_token' => $props['authToken']])->assertStatus(403);

    expect(OAuthConsentRecord::query()->count())->toBe(1)
        ->and(Cache::get('mcp-oauth:consent-claim:v1:'.hash('sha256', $props['authToken'])))->toBeTrue();
})->with([
    'approve' => ['POST', McpConsentApprovedEvent::class],
    'deny' => ['DELETE', McpConsentDeniedEvent::class],
]);

it('keeps a decided consent page claimed for the session lifetime', function (): void {
    $this->freezeTime();
    config(['session.lifetime' => 5]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $props = renderConsentPage($this, $this->createUser(), $this->createClient());
    $claimKey = 'mcp-oauth:consent-claim:v1:'.hash('sha256', $props['authToken']);

    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertRedirect();
    $this->travel(299)->seconds();
    expect(Cache::has($claimKey))->toBeTrue();
    $this->travel(2)->seconds();
    expect(Cache::has($claimKey))->toBeFalse();
});

it('keeps the consent page decidable once after a refused choice or a failed issuance', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $props = renderConsentPage($this, $this->createUser(), $this->createClient());
    $isIssuanceFailing = true;
    Event::listen('eloquent.created: '.Passport::authCode()::class, static function () use (&$isIssuanceFailing): void {
        if ($isIssuanceFailing) {
            $isIssuanceFailing = false;

            throw OAuthServerException::serverError('Authorization code issuance failed.');
        }
    });

    $this->postJson('/oauth/authorize', validApproval($props['authToken'], ['scopes' => ['admin']]))->assertStatus(422);
    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertStatus(500);
    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertRedirect();
    $this->delete('/oauth/authorize', ['auth_token' => $props['authToken']])->assertStatus(403);

    expect(DB::table('oauth_auth_codes')->count())->toBe(1);
});

it('refuses an approval when the user may not grant anything', function (): void {
    $this->enableOAuth(new ConsentOptionsData(
        scopes: [new ConsentOptionData('mcp:read', 'Read', isGrantable: true)],
        roles: [],
        resources: [],
        isResourceSelectionRequired: false,
        canGrant: false,
    ));
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);

    expect($props['options']['canGrant'])->toBeFalse();

    $this->post('/oauth/authorize', ['auth_token' => $props['authToken'], 'scopes' => ['mcp:read']])
        ->assertStatus(403);

    expect($this->grantStore()->replacedDecisions)->toBe([]);
});

it('judges the posted choices against the offered options, never the form', function (array $overrides, string $errorField): void {
    $consentProvider = $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);

    $this->postJson('/oauth/authorize', validApproval($props['authToken'], $overrides))
        ->assertStatus(422)
        ->assertJsonValidationErrors([$errorField]);

    expect($this->grantStore()->replacedDecisions)->toBe([])
        ->and($consentProvider->validatedDecisions)->toBe([])
        ->and(OAuthConsentRecord::query()->count())->toBe(0)
        ->and($this->hasPendingAuthorization($props['authToken']))->toBeTrue();
})->with([
    'scope not grantable' => [['scopes' => ['admin']], 'scopes.0'],
    'scope not offered' => [['scopes' => ['mcp:read', 'billing']], 'scopes.1'],
    'no scope' => [['scopes' => []], 'scopes'],
    'scopes as a string' => [['scopes' => 'mcp:read'], 'scopes'],
    'scopes as an object' => [['scopes' => ['first' => 'mcp:read']], 'scopes'],
    'scope that is not a string' => [['scopes' => [['mcp:read']]], 'scopes.0'],
    'resources as an object' => [['resources' => ['first' => 'news']], 'resources'],
    'role that is not a string' => [['role' => ['editor']], 'role'],
    'duplicate scopes' => [['scopes' => ['mcp:read', 'mcp:read']], 'scopes.0'],
    'duplicate resources' => [['resources' => ['news', 'news']], 'resources.0'],
    'role not grantable' => [['role' => 'owner'], 'role'],
    'role not offered' => [['role' => 'super-admin'], 'role'],
    'missing role' => [['role' => null], 'role'],
    'resource not grantable' => [['resources' => ['secret']], 'resources.0'],
    'resource not offered' => [['resources' => ['payroll']], 'resources.0'],
    'silence is not every resource' => [['resources' => []], 'resources'],
    'resources omitted' => [['resources' => null], 'resources'],
    'all_resources not a boolean' => [['all_resources' => 'yes'], 'all_resources'],
    'organisation when none is offered' => [['organisation' => '0193b6a4-0000-7000-8000-00000000000a'], 'organisation'],
]);

it('refuses a role when the product offers no role choice', function (): void {
    $this->enableOAuth(new ConsentOptionsData(
        scopes: [new ConsentOptionData('mcp:read', 'Read', isGrantable: true)],
        roles: [],
        resources: [],
        isResourceSelectionRequired: false,
        canGrant: true,
    ));
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);

    $this->postJson('/oauth/authorize', ['auth_token' => $props['authToken'], 'scopes' => ['mcp:read'], 'role' => 'editor'])
        ->assertStatus(422)
        ->assertJsonValidationErrors(['role']);

    $this->post('/oauth/authorize', ['auth_token' => $props['authToken'], 'scopes' => ['mcp:read']])
        ->assertRedirect();

    $decision = $this->grantStore()->replacedDecisions[0];

    expect($decision->role)->toBeNull()
        ->and($decision->resources)->toBe([])
        ->and($decision->hasAllResources)->toBeFalse();
});

it('asks for the organisation when the user belongs to more than one', function (array $posted, ?string $errorField, ?string $organisation): void {
    $defaultOptions = AuthorizeFlowTestCase::defaultConsentOptions();
    $this->enableOAuth(new ConsentOptionsData(
        scopes: $defaultOptions->scopes,
        roles: $defaultOptions->roles,
        resources: $defaultOptions->resources,
        isResourceSelectionRequired: true,
        canGrant: true,
        organisations: [
            new ConsentOptionData('0193b6a4-0000-7000-8000-00000000000a', 'Acme', isGrantable: true),
            new ConsentOptionData('0193b6a4-0000-7000-8000-00000000000b', 'Globex', isGrantable: true),
            new ConsentOptionData('0193b6a4-0000-7000-8000-00000000000c', 'Initech', isGrantable: false),
        ],
    ));
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $user = $this->createUser();
    TestGrantCeiling::owner((string) $user->getKey(), $organisation);
    $props = renderConsentPage($this, $user, $client);

    expect($props['options']['organisations'][1]['label'])->toBe('Globex');

    $response = $this->postJson('/oauth/authorize', validApproval($props['authToken'], $posted));

    if ($errorField !== null) {
        $response->assertStatus(422)->assertJsonValidationErrors([$errorField]);

        expect($this->grantStore()->replacedDecisions)->toBe([]);

        return;
    }

    $response->assertRedirect();

    expect($this->grantStore()->replacedDecisions[0]->attributes)->toBe(['organisation' => $organisation])
        ->and(OAuthConsentRecord::query()->sole()->attributes)->toBe(['organisation' => $organisation]);
})->with([
    'missing' => [[], 'organisation', null],
    'not offered' => [['organisation' => 'umbrella'], 'organisation', null],
    'not grantable' => [['organisation' => '0193b6a4-0000-7000-8000-00000000000c'], 'organisation', null],
    'chosen' => [['organisation' => '0193b6a4-0000-7000-8000-00000000000b'], null, '0193b6a4-0000-7000-8000-00000000000b'],
]);

it('uses the only organisation without asking, and refuses one it was not offered', function (): void {
    $organisation = (string) Str::uuid7();
    $defaultOptions = AuthorizeFlowTestCase::defaultConsentOptions();
    $this->enableOAuth(new ConsentOptionsData(
        scopes: $defaultOptions->scopes,
        roles: $defaultOptions->roles,
        resources: $defaultOptions->resources,
        isResourceSelectionRequired: true,
        canGrant: true,
        organisations: [new ConsentOptionData($organisation, 'Acme', isGrantable: true)],
    ));
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $user = $this->createUser();
    TestGrantCeiling::owner((string) $user->getKey(), $organisation);
    $props = renderConsentPage($this, $user, $client);

    $this->postJson('/oauth/authorize', validApproval($props['authToken'], ['organisation' => 'globex']))
        ->assertStatus(422)
        ->assertJsonValidationErrors(['organisation']);

    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertRedirect();

    expect($this->grantStore()->replacedDecisions[0]->attributes)->toBe(['organisation' => $organisation]);
});

it('refuses the only organisation when it is not grantable', function (): void {
    $defaultOptions = AuthorizeFlowTestCase::defaultConsentOptions();
    $this->enableOAuth(new ConsentOptionsData(
        scopes: $defaultOptions->scopes,
        roles: $defaultOptions->roles,
        resources: $defaultOptions->resources,
        isResourceSelectionRequired: true,
        canGrant: true,
        organisations: [new ConsentOptionData((string) Str::uuid7(), 'Acme', isGrantable: false)],
    ));
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);

    $this->postJson('/oauth/authorize', validApproval($props['authToken']))
        ->assertStatus(422)
        ->assertJsonPath('errors.organisation.0', 'You cannot grant access for this organisation.');
});

it('lets the product refuse the decision after the package checks', function (): void {
    $this->enableOAuth();
    app()->instance(ConsentProviderContract::class, new FakeConsentProvider(
        AuthorizeFlowTestCase::defaultConsentOptions(),
        static function (ConsentDecisionData $decision): void {
            throw ValidationException::withMessages(['scopes' => 'The product refuses this combination.']);
        },
    ));
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);

    $this->postJson('/oauth/authorize', validApproval($props['authToken']))
        ->assertStatus(422)
        ->assertJsonValidationErrors(['scopes']);

    expect($this->grantStore()->replacedDecisions)->toBe([])
        ->and(OAuthConsentRecord::query()->count())->toBe(0);
});

it('revokes the earlier codes and tokens of the same client and user on a new consent', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $otherClient = $this->createClient();
    $user = $this->createUser();
    $otherUser = $this->createUser();
    $clientId = (string) $client->getKey();

    $insertCredentials = function (string $suffix, string $credentialClientId, string $userId): void {
        $grant = new GrantRecordData((string) Str::uuid7(), $credentialClientId, $userId, false, ['mcp:use'], null, null);
        $this->grantStore()->seed($grant);
        DB::table('oauth_auth_codes')->insert(['id' => 'code-'.$suffix, 'user_id' => $userId, 'client_id' => $credentialClientId, 'scopes' => '["mcp:use"]', 'revoked' => false, 'expires_at' => now()->addMinutes(5)]);
        DB::table('oauth_auth_code_exchanges')->insert(['auth_code_id' => 'code-'.$suffix, 'grant_id' => $grant->id, 'user_identifier' => $userId, 'created_at' => now()]);
        DB::table('oauth_access_tokens')->insert(['id' => 'token-'.$suffix, 'user_id' => $userId, 'client_id' => $credentialClientId, 'grant_binding_id' => $grant->id, 'scopes' => '["mcp:use"]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
        DB::table('oauth_refresh_tokens')->insert(['id' => 'refresh-'.$suffix, 'access_token_id' => 'token-'.$suffix, 'revoked' => false, 'expires_at' => now()->addDays(30)]);
    };

    $insertCredentials('mine', $clientId, (string) $user->getKey());
    $insertCredentials('other-user', $clientId, (string) $otherUser->getKey());
    $insertCredentials('other-client', (string) $otherClient->getKey(), (string) $user->getKey());

    $props = renderConsentPage($this, $user, $client);
    $this->post('/oauth/authorize', validApproval($props['authToken']))->assertRedirect();

    $isRevoked = static fn (string $table, string $id): bool => (bool) DB::table($table)->where('id', $id)->value('revoked');

    expect($isRevoked('oauth_auth_codes', 'code-mine'))->toBeTrue()
        ->and($isRevoked('oauth_access_tokens', 'token-mine'))->toBeTrue()
        ->and($isRevoked('oauth_refresh_tokens', 'refresh-mine'))->toBeTrue()
        ->and($isRevoked('oauth_auth_codes', 'code-other-user'))->toBeFalse()
        ->and($isRevoked('oauth_access_tokens', 'token-other-user'))->toBeFalse()
        ->and($isRevoked('oauth_refresh_tokens', 'refresh-other-user'))->toBeFalse()
        ->and($isRevoked('oauth_auth_codes', 'code-other-client'))->toBeFalse()
        ->and($isRevoked('oauth_access_tokens', 'token-other-client'))->toBeFalse()
        ->and($isRevoked('oauth_refresh_tokens', 'refresh-other-client'))->toBeFalse()
        ->and(DB::table('oauth_auth_codes')->where('client_id', $clientId)->where('user_id', $user->getKey())->where('revoked', false)->count())->toBe(1);
});

it('sends a guest approval or denial to login', function (string $method): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    $this->call($method, '/oauth/authorize', ['auth_token' => 'x'])->assertRedirect('/login');
})->with(['POST', 'DELETE']);

it('refuses an approval or denial from a user whose email is not verified', function (string $method): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $props = renderConsentPage($this, $this->createUser(isEmailVerified: false), $this->createClient());

    $this->json($method, '/oauth/authorize', validApproval($props['authToken']))
        ->assertStatus(403)
        ->assertHeaderMissing('Location');

    expect(OAuthConsentRecord::query()->count())->toBe(0)
        ->and($this->grantStore()->replacedDecisions)->toBe([]);
})->with(['POST', 'DELETE']);

it('protects approve and deny with the CSRF token', function (string $method): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);
    // Laravel skips CSRF checks while running unit tests; leave testing mode.
    $this->app['env'] = 'local';

    $this->call($method, '/oauth/authorize', validApproval($props['authToken']))->assertStatus(419);

    $this->call($method, '/oauth/authorize', validApproval($props['authToken'], ['_token' => session()->token()]))
        ->assertRedirect();
})->with(['POST', 'DELETE']);

// --- Deny --------------------------------------------------------------------

it('denies: access_denied with state and iss, a denied record kept 90 days, nothing granted', function (): void {
    Event::fake([McpConsentDeniedEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $user = $this->createUser();
    $props = renderConsentPage($this, $user, $client);
    $this->freezeSecond();

    $response = $this->delete('/oauth/authorize', ['auth_token' => $props['authToken']]);

    $location = (string) $response->headers->get('Location');
    $parameters = queryOfLocation($location);

    expect($response->getStatusCode())->toBe(302)
        ->and($location)->toStartWith(AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI.'?')
        ->and($parameters['error'])->toBe('access_denied')
        ->and($parameters['state'])->toBe('state-1234')
        ->and($parameters['iss'])->toBe('https://mcp-oauth.test')
        ->and($parameters)->not->toHaveKey('code')
        ->and($this->grantStore()->replacedDecisions)->toBe([])
        ->and(DB::table('oauth_auth_codes')->count())->toBe(0)
        ->and($this->hasPendingAuthorization($props['authToken']))->toBeFalse();

    $consentRecord = OAuthConsentRecord::query()->sole();

    expect($consentRecord->decision)->toBe('denied')
        ->and($consentRecord->grant_id)->toBeNull()
        ->and($consentRecord->granted_scopes)->toBeNull()
        ->and($consentRecord->requested_scopes)->toBe(['mcp:use'])
        ->and($consentRecord->redirect_host)->toBe('app.example')
        ->and($consentRecord->retention_until?->toDateTimeString())->toBe(now('UTC')->addDays(90)->toDateTimeString());

    Event::assertDispatched(McpConsentDeniedEvent::class, static fn (McpConsentDeniedEvent $event): bool => $event->clientId === (string) $client->getKey()
        && $event->userIdentifier === hash_hmac('sha256', 'mcp-oauth:access-token-subject:'.((string) $user->getKey()), (string) config('app.key')));
});

it('leaves an Inertia denial with a full-page location to the client', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);

    $response = $this->delete('/oauth/authorize', ['auth_token' => $props['authToken']], INERTIA_HEADERS);

    $response->assertStatus(409);
    expect((string) $response->headers->get('X-Inertia-Location'))->toContain('error=access_denied');
});

it('refuses a denial without a pending request and records nothing', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    $this->actingAs($this->createUser())
        ->delete('/oauth/authorize', ['auth_token' => 'guess'])
        ->assertStatus(403)
        ->assertHeaderMissing('Location');

    expect(OAuthConsentRecord::query()->count())->toBe(0);
});

// --- Review hardening (SF1–SF3, prompt=login) -------------------------------

it('never skips consent, even when the product client model would', function (): void {
    $this->enableOAuth();
    Passport::useClientModel(SkippingAuthorizationClient::class);
    McpOAuthRoutes::register();
    $client = $this->createClient();

    try {
        $response = $this->actingAs($this->createUser())->get($this->authorizeUrl($client));
    } finally {
        Passport::useClientModel(Client::class);
    }

    $response->assertStatus(500)->assertHeaderMissing('Location');

    expect(DB::table('oauth_auth_codes')->count())->toBe(0)
        ->and($this->grantStore()->replacedDecisions)->toBe([]);
});

it('keeps the framing headers on a CSRF failure and an unsupported method', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $props = renderConsentPage($this, $this->createUser(), $client);
    $unsupportedMethod = $this->put('/oauth/authorize');
    // Laravel skips CSRF checks while running unit tests; leave testing mode.
    $this->app['env'] = 'local';

    $csrfFailure = $this->post('/oauth/authorize', validApproval($props['authToken']));

    $csrfFailure->assertStatus(419)->assertHeader('X-Frame-Options', 'DENY');
    $unsupportedMethod->assertStatus(405)->assertHeader('X-Frame-Options', 'DENY');

    expect($csrfFailure->headers->all('content-security-policy'))->toBe(["frame-ancestors 'none'"])
        ->and($unsupportedMethod->headers->all('content-security-policy'))->toBe(["frame-ancestors 'none'"]);
});

it('keeps the framing headers on the browser 503 page', function (): void {
    $this->enableOAuth();
    config()->set('passport.private_key', '');
    config()->set('passport.public_key', '');
    $missingKeyDirectory = sys_get_temp_dir().'/mcp-oauth-framing-no-keys-'.uniqid('', true);
    mkdir($missingKeyDirectory, 0700);
    Passport::loadKeysFrom($missingKeyDirectory);
    McpOAuthRoutes::register();

    $response = $this->get($this->authorizeUrl($this->createClient()), ['Accept' => 'text/html']);

    $response->assertStatus(503)->assertHeader('X-Frame-Options', 'DENY');

    expect($response->headers->all('content-security-policy'))->toBe(["frame-ancestors 'none'"]);
});

it('replaces an iss the registered redirect URI already carries', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $redirectUri = 'https://app.example/callback?iss=https%3A%2F%2Fevil.example&next=/a?b=1&tenant=7';
    $client = $this->createClient([$redirectUri]);
    $user = $this->createUser();
    $consentPage = $this->actingAs($user)->get($this->authorizeUrl($client, ['redirect_uri' => $redirectUri]), INERTIA_HEADERS);
    $this->post('/oauth/authorize', validApproval($consentPage->json('props.authToken')))->assertRedirect();

    $response = $this->get($this->authorizeUrl($client, ['prompt' => 'none', 'redirect_uri' => $redirectUri]));

    $query = Str::after((string) $response->headers->get('Location'), '?');
    $issValues = array_values(array_filter(
        explode('&', $query),
        static fn (string $pair): bool => urldecode(Str::before($pair, '=')) === 'iss',
    ));

    expect($issValues)->toBe(['iss='.urlencode('https://mcp-oauth.test')])
        ->and(queryOfLocation((string) $response->headers->get('Location')))->toMatchArray([
            'next' => '/a?b=1',
            'tenant' => '7',
            'error' => 'consent_required',
            'state' => 'state-1234',
        ]);
});

it('ignores prompt=login, so a link cannot sign the user out', function (string $prompt): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $user = $this->createUser();

    $this->actingAs($user)
        ->get($this->authorizeUrl($this->createClient(), ['prompt' => $prompt]), INERTIA_HEADERS)
        ->assertOk()
        ->assertJsonPath('component', 'oauth/authorize');

    $this->assertAuthenticatedAs($user);
})->with(['login', 'login consent', 'consent login']);

// --- Loopback-only redirect warning (S3) ----------------------------------------

it('flags the callback this request returns to when it is loopback http, so the page can warn (S3)', function (array $redirectUris, string $selectedRedirectUri, bool $isLoopback): void {
    $this->enableOAuth();
    config()->set('mcp.custom_schemes', ['cursor']);
    McpOAuthRoutes::register();
    $client = $this->createClient($redirectUris);

    $this->actingAs($this->createUser())
        ->get($this->authorizeUrl($client, ['redirect_uri' => $selectedRedirectUri]), INERTIA_HEADERS)
        ->assertOk()
        ->assertJsonPath('props.client.isRedirectLoopback', $isLoopback);
})->with([
    'loopback only' => [['http://127.0.0.1:33418/callback', 'http://localhost/callback', 'http://[::1]/callback'], 'http://[::1]/callback', true],
    'mixed, the loopback one selected' => [['https://app.example/callback', 'http://127.0.0.1/callback'], 'http://127.0.0.1/callback', true],
    'mixed, the https one selected' => [['http://127.0.0.1/callback', 'https://app.example/callback'], 'https://app.example/callback', false],
    'https' => [['https://app.example/callback'], 'https://app.example/callback', false],
    'a private-use scheme' => [['cursor://anysphere.cursor-retrieval/oauth/callback'], 'cursor://anysphere.cursor-retrieval/oauth/callback', false],
]);

it('flags a loopback callback when the request names none and the first registered one is used', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient(['http://127.0.0.1/callback']);

    $this->actingAs($this->createUser())
        ->get($this->authorizeUrl($client, ['redirect_uri' => null]), INERTIA_HEADERS)
        ->assertOk()
        ->assertJsonPath('props.client.isRedirectLoopback', true);
});

// --- The session guard the authorize controller signs users in with ---------

it('gives the authorize controller the guard passport.guard names', function (): void {
    $this->enableOAuth();
    config()->set('auth.guards.consent', ['driver' => 'session', 'provider' => 'users']);
    config()->set('passport.guard', 'consent');

    $controller = app(AuthorizeClientController::class);

    expect((new ReflectionProperty($controller, 'guard'))->getValue($controller))->toBe(Auth::guard('consent'));
});

it('fails closed with a config error when passport.guard is not a session guard', function (): void {
    $this->enableOAuth();
    Auth::viaRequest('stateless', static fn (): null => null);
    config()->set('auth.guards.stateless', ['driver' => 'stateless', 'provider' => 'users']);
    config()->set('passport.guard', 'stateless');

    expect(fn () => app(AuthorizeClientController::class))
        ->toThrow(InvalidMcpOAuthConfigException::class, 'passport.guard');
});

it('uses the Passport session guard for consent submission', function (string $method): void {
    config([
        'auth.guards.oauth_session' => ['driver' => 'session', 'provider' => 'users'],
        'passport.guard' => 'oauth_session',
    ]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $this->actingAs($this->createUser(), 'oauth_session');
    app('auth')->shouldUse('web');

    $page = $this->get($this->authorizeUrl($client), INERTIA_HEADERS)->assertOk();
    $this->call($method, '/oauth/authorize', validApproval($page->json('props.authToken')))
        ->assertRedirectContains(AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI);
})->with(['approve' => ['POST'], 'deny' => ['DELETE']]);

it('resolves the pending consent user through the configured Passport guard', function (?string $configuredGuard, ?string $expectedGuard): void {
    config([
        'auth.guards.oauth_session' => ['driver' => 'session', 'provider' => 'users'],
        'passport.guard' => $configuredGuard,
    ]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $user = $this->createUser();
    $page = $this->actingAs($user, $expectedGuard ?? 'web')->get($this->authorizeUrl($client), INERTIA_HEADERS)->assertOk();

    $approval = Request::create('/oauth/authorize', 'POST', ['auth_token' => $page->json('props.authToken')]);
    $approval->setLaravelSession(session()->driver());
    $approval->setUserResolver(static fn (?string $guard): ?TestUser => $guard === $expectedGuard ? $user : null);

    expect(app(PendingAuthorizationRequestService::class)->peek($approval)->client->getKey())->toBe($client->getKey());
})->with([
    'named guard' => ['oauth_session', 'oauth_session'],
    'default guard' => [null, null],
    'empty guard' => ['', null],
]);

it('records a valid UTF-8 snapshot of an invalid user agent', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $props = renderConsentPage($this, $this->createUser(), $this->createClient());

    $this->delete('/oauth/authorize', ['auth_token' => $props['authToken']], ['User-Agent' => "Test/\xff"])->assertRedirect();

    $agent = OAuthConsentRecord::query()->sole()->user_agent;
    expect(mb_check_encoding($agent, 'UTF-8'))->toBeTrue()
        ->and($agent)->toStartWith('Test/');
});

it('resolves consent options from the current worker request container', function (): void {
    $bootConsent = $this->enableOAuth();
    $client = $this->createClient();
    $user = $this->createUser();
    $this->mock(ConsentViewContract::class)
        ->shouldReceive('render')->once()->andReturn(response('consent'));
    $boot = $this->app;
    $sandbox = clone $boot;
    $requestConsent = new FakeConsentProvider(AuthorizeFlowTestCase::defaultConsentOptions());
    $sandbox->instance(ConsentProviderContract::class, $requestConsent);
    $sandbox->instance('app', $sandbox);
    Container::setInstance($sandbox);

    try {
        $request = Request::create($this->authorizeUrl($client));
        $request->setLaravelSession($sandbox->make('session')->driver());
        $view = $sandbox->make(AuthorizationViewResponse::class);
        $response = $view->withParameters([
            'request' => $request,
            'user' => $user,
            'client' => $client,
            'scopes' => [],
            'authToken' => 'test-session-token',
        ])->toResponse($request);

        expect($response->getStatusCode())->toBe(200)
            ->and($requestConsent->askedClients)->toHaveCount(1)
            ->and($bootConsent->askedClients)->toBe([]);
    } finally {
        Container::setInstance($boot);
    }
});
