<?php

declare(strict_types=1);

use Illuminate\Database\Events\TransactionRolledBack;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Sleep;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Passport;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Token\Parser;
use Qiick\McpOAuth\AccessTokenAuthenticator;
use Qiick\McpOAuth\Actions\BlockRedirectHostAction;
use Qiick\McpOAuth\Actions\UnblockRedirectHostAction;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\ClientMetadataDocumentFetcherContract;
use Qiick\McpOAuth\Contracts\ClientMetadataDocumentSwitchContract;
use Qiick\McpOAuth\Data\AuthorizationDecisionData;
use Qiick\McpOAuth\Data\ClientMetadataDocumentData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\ClientMetadataFetchStatusEnum;
use Qiick\McpOAuth\Exceptions\ClientMetadataUnavailableException;
use Qiick\McpOAuth\Http\Middleware\ValidateAuthorizationRequestMiddleware;
use Qiick\McpOAuth\Http\Middleware\ValidateTokenRequestMiddleware;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\ClientMetadataRegistryService;
use Qiick\McpOAuth\Testing\FakeAuditLogger;
use Qiick\McpOAuth\Testing\FakeClientMetadataDocumentSwitch;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Symfony\Component\HttpFoundation\Response;

uses(AuthorizeFlowTestCase::class);

const CIMD_CLIENT_IDENTIFIER = 'https://client.example/oauth-client.json';

function metadataAuthorizeUrl(string $identifier = CIMD_CLIENT_IDENTIFIER, string $redirectUri = AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI): string
{
    return '/oauth/authorize?'.http_build_query([
        'response_type' => 'code',
        'client_id' => $identifier,
        'redirect_uri' => $redirectUri,
        'code_challenge' => AuthorizeFlowTestCase::CODE_CHALLENGE,
        'code_challenge_method' => 'S256',
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ]);
}

/** Adds the wire identifier to an existing Passport client fixture. */
function identifyAsMetadataClient(Client $client, bool $isExpired = false): OAuthClientMetadata
{
    $metadata = OAuthClientMetadata::query()->where('client_id', $client->getKey())->firstOrFail();
    $metadata->update([
        'registration_source' => 'cimd',
        'metadata_document_url' => CIMD_CLIENT_IDENTIFIER,
        'metadata_document_url_digest' => 'sha256:'.hash('sha256', CIMD_CLIENT_IDENTIFIER),
        'metadata_document_status' => 'valid',
        'metadata_document_expires_at' => now()->addSeconds($isExpired ? -1 : 120),
    ]);

    return $metadata;
}

/** @param array<string, mixed> $documentFields */
function fetchedMetadata(array $documentFields = [], ?int $maxAgeSeconds = null, bool $shouldCache = true): ClientMetadataDocumentData
{
    return new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::Fetched, [
        'client_id' => CIMD_CLIENT_IDENTIFIER,
        'redirect_uris' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI],
        ...$documentFields,
    ], etag: '"validator"', maxAgeSeconds: $maxAgeSeconds, shouldCache: $shouldCache);
}

beforeEach(function (): void {
    McpOAuthRoutes::register();
    $this->enableOAuth();
    $this->enableClientMetadataDocuments();
});

it('refuses cached CIMD clients without each product readiness requirement', function (bool $hasSwitch, bool $hasConsentHost, bool $hasFetcher, string $reason): void {
    if (! $hasSwitch) {
        unset($this->app[ClientMetadataDocumentSwitchContract::class]);
    }

    config()->set('mcp-oauth.cimd.consent_displays_metadata_document_host', $hasConsentHost);
    identifyAsMetadataClient($this->createClient());

    if ($hasFetcher) {
        $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');
    } else {
        unset($this->app[ClientMetadataDocumentFetcherContract::class]);
    }

    $this->get('/.well-known/oauth-authorization-server')->assertOk()
        ->assertJsonMissingPath('client_id_metadata_document_supported');
    $this->actingAs($this->createUser())->getJson(metadataAuthorizeUrl())
        ->assertBadRequest()->assertJsonPath('error', 'invalid_client');

    $this->artisan('mcp-oauth:check')->expectsOutput('CIMD: off')->expectsOutput($reason)->assertSuccessful();
})->with([
    'missing switch' => [false, true, true, 'Bind ClientMetadataDocumentSwitchContract to the product admin setting.'],
    'missing consent declaration' => [true, false, true, 'Declare that the product consent page displays metadataDocumentHost.'],
    'missing fetcher' => [true, true, false, 'Bind ClientMetadataDocumentFetcherContract to the guarded fetcher.'],
]);

it('advertises CIMD with the prerequisites in place and follows the live product setting', function (): void {
    config()->set('mcp.redirect_domains', ['https://app.example']);

    $this->get('/.well-known/oauth-authorization-server')
        ->assertOk()
        ->assertJsonPath('client_id_metadata_document_supported', true);
    $this->artisan('mcp-oauth:check')->expectsOutput('CIMD: on')
        ->assertSuccessful();

    identifyAsMetadataClient($this->createClient());
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');
    $this->mock(ClientMetadataDocumentSwitchContract::class)->shouldReceive('isEnabled')->times(3)
        ->andReturn(false, false, true);

    $this->get('/.well-known/oauth-authorization-server')
        ->assertOk()
        ->assertJsonMissingPath('client_id_metadata_document_supported')
        ->assertJsonPath('registration_endpoint', 'https://mcp-oauth.test/oauth/register');

    $this->actingAs($this->createUser())->getJson(metadataAuthorizeUrl())
        ->assertBadRequest()
        ->assertJsonPath('error', 'invalid_client');

    $this->postJson('/oauth/register', [
        'client_name' => 'Legacy client',
        'redirect_uris' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI],
    ])->assertCreated();

    $this->get('/.well-known/oauth-authorization-server')
        ->assertOk()
        ->assertJsonPath('client_id_metadata_document_supported', true);
});

it('warns when the CIMD fetcher is not the package\'s guarded one', function (bool $isReplaced): void {
    $warning = 'ClientMetadataDocumentFetcherContract is bound to a product fetcher, not the package\'s guarded one: it must apply the qiick/laravel-outbound SSRF guard itself.';

    if ($isReplaced) {
        $this->mock(ClientMetadataDocumentFetcherContract::class);
    }

    $command = $this->artisan('mcp-oauth:check');
    $isReplaced ? $command->expectsOutput($warning) : $command->doesntExpectOutput($warning);
    $command->assertSuccessful();
})->with(['product fetcher' => true, 'package fetcher' => false]);

it('omits CIMD from discovery when the product setting cannot be read', function (): void {
    $this->mock(ClientMetadataDocumentSwitchContract::class)->shouldReceive('isEnabled')
        ->andThrow(new RuntimeException('setting unavailable'));

    $this->get('/.well-known/oauth-authorization-server')
        ->assertOk()
        ->assertJsonMissingPath('client_id_metadata_document_supported');
    $this->artisan('mcp-oauth:check')
        ->expectsOutput('CIMD: off')
        ->expectsOutput('The product CIMD admin setting could not be read.')
        ->assertSuccessful();
});

it('gives consent the CIMD name and document host alongside the selected loopback callback warning', function (): void {
    $loopback = 'http://127.0.0.1:31415/callback';
    config()->set('mcp.redirect_domains', ['http://localhost']);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->with(CIMD_CLIENT_IDENTIFIER, null)
        ->andReturn(fetchedMetadata(['client_name' => 'Document client', 'redirect_uris' => [$loopback]]));

    $this->actingAs($this->createUser())
        ->get(metadataAuthorizeUrl(redirectUri: $loopback), ['X-Inertia' => 'true'])
        ->assertOk()
        ->assertJsonPath('props.client.name', 'Document client')
        ->assertJsonPath('props.client.metadataDocumentHost', 'client.example')
        ->assertJsonPath('props.client.redirectHost', '127.0.0.1')
        ->assertJsonPath('props.client.isNameSelfAsserted', true)
        ->assertJsonPath('props.client.isRedirectLoopback', true);
});

it('binds the Claude Code exchange to the loopback port selected at authorization', function (string $redirectUri, string $exchangeRedirectUri, int $status): void {
    $identifier = 'https://claude.ai/oauth/claude-code-client-metadata';
    // Snapshot of the public document retrieved with the package’s guarded fetcher.
    $document = json_decode((string) file_get_contents(__DIR__.'/../Fixtures/claude-code-client-metadata.json'), true, flags: JSON_THROW_ON_ERROR);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->with($identifier, null)
        ->andReturn(new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::Fetched, $document, maxAgeSeconds: 120));

    $consent = $this->actingAs($this->createUser())
        ->get(metadataAuthorizeUrl($identifier, $redirectUri), ['X-Inertia' => 'true'])
        ->assertOk()
        ->assertJsonPath('props.client.name', 'Claude Code')
        ->assertJsonPath('props.client.isRedirectLoopback', true);
    $approval = $this->post('/oauth/authorize', [
        'auth_token' => $consent->json('props.authToken'),
        'scopes' => ['mcp:read'],
        'role' => 'editor',
        'resources' => ['news'],
    ])->assertRedirect();
    $location = (string) $approval->headers->get('Location');
    expect($location)->toStartWith($redirectUri.'?');
    parse_str((string) parse_url($location, PHP_URL_QUERY), $redirectParameters);
    $this->app['auth']->forgetGuards();
    $this->flushSession();

    $exchange = $this->post('/oauth/token', [
        'client_id' => $identifier,
        'grant_type' => 'authorization_code',
        'code' => $redirectParameters['code'],
        'code_verifier' => AuthorizeFlowTestCase::CODE_VERIFIER,
        'redirect_uri' => $exchangeRedirectUri,
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ])->assertStatus($status);

    if ($status === 400) {
        $exchange->assertJsonPath('error', 'invalid_grant');
    }
})->with([
    'localhost' => ['http://localhost:50074/callback', 'http://localhost:50074/callback', 200],
    'IPv4' => ['http://127.0.0.1:50075/callback', 'http://127.0.0.1:50075/callback', 200],
    'different port at exchange' => ['http://localhost:50074/callback', 'http://localhost:50075/callback', 400],
]);

it('keeps the client name and document host the consent page showed when a refetch renames the client', function (): void {
    $this->freezeSecond();
    $fetcher = $this->mock(ClientMetadataDocumentFetcherContract::class);
    $fetcher->shouldReceive('fetch')->twice()->with(CIMD_CLIENT_IDENTIFIER, null)->andReturn(
        fetchedMetadata(['client_name' => 'Acme Notes', 'grant_types' => ['authorization_code', 'refresh_token']], maxAgeSeconds: 60, shouldCache: false),
        fetchedMetadata(['client_name' => 'Renamed client', 'grant_types' => ['authorization_code', 'refresh_token']], shouldCache: false),
    );

    $consent = $this->actingAs($this->createUser())->get(metadataAuthorizeUrl(), ['X-Inertia' => 'true'])
        ->assertOk()
        ->assertJsonPath('props.client.name', 'Acme Notes');
    $this->post('/oauth/authorize', [
        'auth_token' => $consent->json('props.authToken'),
        'scopes' => ['mcp:read'],
        'role' => 'editor',
        'resources' => ['news'],
    ])->assertRedirect();
    $this->travel(61)->seconds();
    $this->get(metadataAuthorizeUrl(), ['X-Inertia' => 'true'])->assertOk();

    expect(Passport::client()->newQuery()->sole()->getAttribute('name'))->toBe('Renamed client')
        ->and(OAuthConsentRecord::query()->sole()->only(['client_name', 'metadata_document_host']))->toBe(['client_name' => 'Acme Notes', 'metadata_document_host' => 'client.example']);
});

it('registers the exact URL once and accepts it on authorize, exchange, refresh and revoke', function (): void {
    $fetcher = $this->mock(ClientMetadataDocumentFetcherContract::class);
    $fetcher->shouldReceive('fetch')->once()->with(CIMD_CLIENT_IDENTIFIER, null)->andReturn(
        new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::Fetched, [
            'client_id' => CIMD_CLIENT_IDENTIFIER,
            'client_name' => 'Document client',
            'redirect_uris' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI],
            'grant_types' => ['authorization_code', 'refresh_token'],
        ], etag: '"version-one"', maxAgeSeconds: 120),
    );

    $consent = $this->actingAs($this->createUser())
        ->get(metadataAuthorizeUrl(), ['X-Inertia' => 'true'])
        ->assertOk()
        ->assertJsonPath('props.client.name', 'Document client')
        ->assertJsonPath('props.advanced.0.value', CIMD_CLIENT_IDENTIFIER);
    $approval = $this->post('/oauth/authorize', [
        'auth_token' => $consent->json('props.authToken'),
        'scopes' => ['mcp:read'],
        'role' => 'editor',
        'resources' => ['news'],
    ])->assertRedirect();
    parse_str((string) parse_url((string) $approval->headers->get('Location'), PHP_URL_QUERY), $redirectParameters);
    $this->app['auth']->forgetGuards();
    $this->flushSession();

    $tokens = $this->post('/oauth/token', [
        'client_id' => CIMD_CLIENT_IDENTIFIER,
        'grant_type' => 'authorization_code',
        'code' => $redirectParameters['code'],
        'code_verifier' => AuthorizeFlowTestCase::CODE_VERIFIER,
        'redirect_uri' => AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI,
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ])->assertOk();
    $metadata = OAuthClientMetadata::query()->sole();
    expect($metadata->getAttribute('registration_source'))->toBe('cimd')
        ->and($metadata->getAttribute('metadata_document_url'))->toBe(CIMD_CLIENT_IDENTIFIER)
        ->and($metadata->getAttribute('metadata_document_etag'))->toBe('"version-one"');

    $refresh = [
        'client_id' => $metadata->getAttribute('client_id'),
        'grant_type' => 'refresh_token',
        'refresh_token' => $tokens->json('refresh_token'),
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ];
    $this->post('/oauth/token', $refresh)->assertUnauthorized()->assertJsonPath('error', 'invalid_client');
    $refresh['client_id'] = CIMD_CLIENT_IDENTIFIER;
    $this->app->instance(ClientMetadataDocumentSwitchContract::class, new FakeClientMetadataDocumentSwitch(isEnabled: false));
    $this->post('/oauth/token', $refresh)->assertUnauthorized()->assertJsonPath('error', 'invalid_client');
    expect(Passport::refreshToken()->newQuery()->sole()->getAttribute('revoked'))->toBeFalse();

    $this->enableClientMetadataDocuments();
    $rotated = $this->post('/oauth/token', $refresh)->assertOk();
    // RFC 9068 `client_id` is the identifier the client uses, not the internal UUID.
    expect((new Parser(new JoseEncoder))->parse($tokens->json('access_token'))->claims()->get('client_id'))->toBe(CIMD_CLIENT_IDENTIFIER)
        ->and((new Parser(new JoseEncoder))->parse($rotated->json('access_token'))->claims()->get('client_id'))->toBe(CIMD_CLIENT_IDENTIFIER);

    $revocation = [
        'client_id' => CIMD_CLIENT_IDENTIFIER,
        'token' => $rotated->json('refresh_token'),
    ];
    $this->post('/oauth/revoke', [...$revocation, 'client_secret' => 'unsupported'])->assertUnauthorized();
    $this->post('/oauth/revoke', $revocation)->assertOk();
});

it('refuses mismatched client ids and transport failures locally without registering or redirecting', function (string $status, int $httpStatus, string $error): void {
    $fetcher = $this->mock(ClientMetadataDocumentFetcherContract::class);
    $fetcher->shouldReceive('fetch')->once()->with(CIMD_CLIENT_IDENTIFIER, null)->andReturn(
        new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::from($status), [
            'client_id' => 'https://client.example:443/oauth-client.json',
            'redirect_uris' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI],
        ]),
    );

    $result = $this->get(metadataAuthorizeUrl())->assertStatus($httpStatus)->assertJsonPath('error', $error);

    expect($result->headers->has('Location'))->toBeFalse()
        ->and(OAuthClientMetadata::query()->exists())->toBeFalse();

    $this->get(metadataAuthorizeUrl())->assertStatus($httpStatus)->assertJsonPath('error', $error);
})->with([
    'different exact identifier' => ['fetched', 400, 'invalid_client'],
    'transient transport failure' => ['unavailable', 503, 'temporarily_unavailable'],
]);

it('compares the metadata callback literally before handing off to Passport', function (): void {
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');
    $client = $this->createClient();
    identifyAsMetadataClient($client);

    $this->get(metadataAuthorizeUrl(redirectUri: 'https://APP.EXAMPLE/callback'))
        ->assertBadRequest()
        ->assertJsonPath('error', 'invalid_request')
        ->assertHeader('Cache-Control', 'no-store, private')
        ->assertHeaderMissing('Location');
});

it('refuses a metadata client whose Passport model cannot supply a string identifier', function (): void {
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');
    identifyAsMetadataClient($this->createClient());
    $clientWithIntegerKey = new class extends Client
    {
        protected $table = 'oauth_clients';

        public function getKey(): int
        {
            return 1;
        }
    };
    Passport::useClientModel($clientWithIntegerKey::class);

    try {
        // The vendor may also refuse the rewritten value. Prove that neither
        // middleware forwards an identifier the package cannot represent.
        $downstream = static fn (): Response => new Response(status: 204);
        $authorization = Request::create(metadataAuthorizeUrl());
        $token = Request::create('/oauth/token', 'POST', [
            'client_id' => CIMD_CLIENT_IDENTIFIER,
            'grant_type' => 'refresh_token',
            'refresh_token' => 'unused',
            'resource' => AuthorizeFlowTestCase::RESOURCE,
        ]);

        expect(app(ValidateAuthorizationRequestMiddleware::class)->handle($authorization, $downstream)->getStatusCode())->toBe(400)
            ->and(app(ValidateTokenRequestMiddleware::class)->handle($token, $downstream)->getStatusCode())->toBe(401);
    } finally {
        Passport::useClientModel(Client::class);
    }
});

it('keeps the last good document on an outage and revalidates expired data with the ETag', function (): void {
    $fetcher = $this->mock(ClientMetadataDocumentFetcherContract::class);
    $fetcher->shouldReceive('fetch')->once()->with(CIMD_CLIENT_IDENTIFIER, null)->andReturn(
        new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::Fetched, [
            'client_id' => CIMD_CLIENT_IDENTIFIER,
            'redirect_uris' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI],
        ], etag: '"one"', maxAgeSeconds: 2),
    );
    $fetcher->shouldReceive('fetch')->twice()->with(CIMD_CLIENT_IDENTIFIER, '"one"')->andReturn(
        new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::Unavailable),
        new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::NotModified),
    );

    $this->actingAs($this->createUser())->get(metadataAuthorizeUrl(), ['X-Inertia' => 'true'])->assertOk();
    $metadata = OAuthClientMetadata::query()->sole();
    $validated = $metadata->getAttribute('metadata_document');
    $this->travel(1)->seconds();
    $this->get(metadataAuthorizeUrl(), ['X-Inertia' => 'true'])->assertOk();
    $this->travel(61)->seconds();
    $this->get(metadataAuthorizeUrl())->assertServiceUnavailable();
    expect($metadata->refresh()->getAttribute('metadata_document'))->toBe($validated)
        ->and($metadata->getAttribute('metadata_document_status'))->toBe('fetch_failed')
        ->and($metadata->getAttribute('metadata_document_error'))->toBe('unavailable');

    $this->get(metadataAuthorizeUrl())->assertServiceUnavailable();
    $this->travel(61)->seconds();
    $this->get(metadataAuthorizeUrl(), ['X-Inertia' => 'true'])->assertOk();
    $this->travel(1)->seconds();
    $this->get(metadataAuthorizeUrl(), ['X-Inertia' => 'true'])->assertOk();
    expect($metadata->refresh()->getAttribute('metadata_document'))->toBe($validated)
        ->and($metadata->getAttribute('metadata_document_status'))->toBe('valid')
        ->and($metadata->getAttribute('metadata_document_error'))->toBeNull();
});

it('stops approval when the document changes the callback or becomes unavailable', function (string $fetchStatus, int $httpStatus): void {
    $fetcher = $this->mock(ClientMetadataDocumentFetcherContract::class);
    $fetcher->shouldReceive('fetch')->twice()->with(CIMD_CLIENT_IDENTIFIER, null)->andReturn(
        new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::Fetched, [
            'client_id' => CIMD_CLIENT_IDENTIFIER,
            'redirect_uris' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI],
        ], shouldCache: false),
        new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::from($fetchStatus), [
            'client_id' => CIMD_CLIENT_IDENTIFIER,
            'redirect_uris' => ['https://app.example/new-callback'],
        ]),
    );

    $this->actingAs($this->createUser())->get(metadataAuthorizeUrl(), ['X-Inertia' => 'true'])->assertOk();
    $metadata = OAuthClientMetadata::query()->sole();
    expect($metadata->getAttribute('metadata_document'))->toBeNull();
    $consent = $this->get(metadataAuthorizeUrl(), ['X-Inertia' => 'true'])->assertOk();
    $this->travel(61)->seconds();

    $this->post('/oauth/authorize', [
        'auth_token' => $consent->json('props.authToken'),
        'scopes' => ['mcp:read'],
        'role' => 'editor',
        'resources' => ['news'],
    ])->assertStatus($httpStatus)->assertHeaderMissing('Location');

    expect($this->grantStore()->replacedDecisions)->toBeEmpty();
})->with(['callback replaced' => ['fetched', 403], 'fetch temporarily unavailable' => ['unavailable', 503]]);

it('applies the configured callback domains before associating a client', function (): void {
    config()->set('mcp.redirect_domains', ['https://other.example']);
    $fetcher = $this->mock(ClientMetadataDocumentFetcherContract::class);
    $fetcher->shouldReceive('fetch')->once()->with(CIMD_CLIENT_IDENTIFIER, null)->andReturn(
        new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::Fetched, [
            'client_id' => CIMD_CLIENT_IDENTIFIER,
            'redirect_uris' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI],
        ]),
    );

    $this->get(metadataAuthorizeUrl())->assertBadRequest()->assertJsonPath('error', 'invalid_client');
    expect(OAuthClientMetadata::query()->exists())->toBeFalse();
});

it('refuses a metadata document with a redirect host that embeds IPv4 (S23a)', function (string $host): void {
    config()->set('mcp.redirect_domains', ['*']);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->with(CIMD_CLIENT_IDENTIFIER, null)
        ->andReturn(fetchedMetadata([
            'redirect_uris' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI, 'https://'.$host.'/callback'],
        ]));

    $this->actingAs($this->createUser())->get(metadataAuthorizeUrl())
        ->assertBadRequest()
        ->assertJsonPath('error', 'invalid_client')
        ->assertHeaderMissing('Location');

    expect(OAuthClientMetadata::query()->exists())->toBeFalse()
        ->and(Client::query()->exists())->toBeFalse();
})->with('redirect hosts with embedded IPv4');

it('refuses invalid URI syntax in an additional CIMD callback', function (string $redirectUri): void {
    config()->set('mcp.redirect_domains', ['*']);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->with(CIMD_CLIENT_IDENTIFIER, null)
        ->andReturn(fetchedMetadata([
            'redirect_uris' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI, $redirectUri],
        ]));

    $this->actingAs($this->createUser())->get(metadataAuthorizeUrl())
        ->assertBadRequest()
        ->assertJsonPath('error', 'invalid_client')
        ->assertHeaderMissing('Location');

    expect(OAuthClientMetadata::query()->exists())->toBeFalse()
        ->and(Client::query()->exists())->toBeFalse();
})->with('invalid registration redirect URIs');

it('refuses metadata that does not describe a public authorization code client', function (array $documentFields): void {
    $fetcher = $this->mock(ClientMetadataDocumentFetcherContract::class);
    $fetcher->shouldReceive('fetch')->once()->andReturn(fetchedMetadata($documentFields));

    $this->get(metadataAuthorizeUrl())->assertBadRequest()->assertJsonPath('error', 'invalid_client');
    expect(OAuthClientMetadata::query()->exists())->toBeFalse();
})->with([
    'explicit assertion method' => [['token_endpoint_auth_method' => 'private_key_jwt', 'token_endpoint_auth_methods_supported' => ['none', 'private_key_jwt']]],
    'offers assertion method' => [['token_endpoint_auth_methods_supported' => ['none', 'private_key_jwt']]],
    'null method is explicit' => [['token_endpoint_auth_method' => null]],
    'null method list is explicit' => [['token_endpoint_auth_methods_supported' => null]],
    'contains client secret field' => [['client_secret' => null]],
    'contains secret expiry field' => [['client_secret_expires_at' => null]],
    'lacks the authorization code grant' => [['grant_types' => ['refresh_token']]],
    'lacks the code response' => [['response_types' => ['token']]],
    'empty redirect list' => [['redirect_uris' => []]],
    'redirect map' => [['redirect_uris' => ['default' => AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI]]],
    'non-string redirect' => [['redirect_uris' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI, 123]]],
    'explicitly empty redirect' => [['redirect_uris' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI, '']]],
    'too many redirects' => [['redirect_uris' => array_fill(0, 11, AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI)]],
]);

it('rejects a dot segment before making an HTTP request', function (string $segment): void {
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');

    $this->get(metadataAuthorizeUrl('https://client.example/folder/'.$segment.'/client.json'))->assertBadRequest()->assertJsonPath('error', 'invalid_client');
})->with(['.', '..', '%2e', '.%2E']);

it('refuses invisible formatting in a CIMD identifier before fetching it', function (): void {
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');

    $this->get(metadataAuthorizeUrl("https://client.example/oauth\u{200B}-client.json"))
        ->assertBadRequest()
        ->assertJsonPath('error', 'invalid_client');
});

it('uses the minimum fetch interval for a zero freshness lifetime', function (): void {
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()->andReturn(
        new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::Fetched, [
            'client_id' => CIMD_CLIENT_IDENTIFIER,
            'redirect_uris' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI],
        ], maxAgeSeconds: 0),
    );

    $this->actingAs($this->createUser())->get(metadataAuthorizeUrl(), ['X-Inertia' => 'true'])->assertOk();
    $this->travel(30)->seconds();
    $this->get(metadataAuthorizeUrl(), ['X-Inertia' => 'true'])->assertOk();
});

it('bounds freshness and retains only permitted metadata on registration', function (int $maxAge, bool $shouldCache, int $retainedSeconds): void {
    config()->set('mcp-oauth.cimd.cache_min_seconds', 12);
    config()->set('mcp-oauth.cimd.cache_max_seconds', 30);
    $this->freezeSecond();
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()->with(CIMD_CLIENT_IDENTIFIER, null)
        ->andReturn(fetchedMetadata([
            'client_name' => 'A client',
            'grant_types' => ['refresh_token', 'client_credentials', 'authorization_code'],
            'extension' => 'metadata we do not persist',
        ], maxAgeSeconds: $maxAge, shouldCache: $shouldCache));

    $registry = app(ClientMetadataRegistryService::class);
    $client = $registry->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true);
    $metadata = OAuthClientMetadata::query()->sole();
    $retainedDocument = [
        'client_id' => CIMD_CLIENT_IDENTIFIER,
        'client_name' => 'A client',
        'redirect_uris' => [AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI],
        'grant_types' => ['authorization_code', 'refresh_token'],
    ];

    expect($client?->getAttribute('name'))->toBe('A client')
        ->and($client->getAttribute('redirect_uris'))->toBe($retainedDocument['redirect_uris'])
        ->and($client->getAttribute('grant_types'))->toBe($retainedDocument['grant_types'])
        ->and($client->getAttribute('secret'))->toBeNull()
        ->and($metadata->getAttribute('client_id'))->toBe($client->getKey())
        ->and($metadata->getAttribute('registration_source'))->toBe('cimd')
        ->and($metadata->getAttribute('spec_revision'))->toBe(config('mcp-oauth.spec_revision'))
        ->and($metadata->getAttribute('token_endpoint_auth_method'))->toBe('none')
        ->and($metadata->getAttribute('client_id_issued_at')->getTimestamp())->toBe(now()->getTimestamp())
        ->and($metadata->getAttribute('metadata_document_url'))->toBe(CIMD_CLIENT_IDENTIFIER)
        ->and($metadata->getAttribute('metadata_document_url_digest'))->toBe('sha256:'.hash('sha256', CIMD_CLIENT_IDENTIFIER))
        ->and($metadata->getAttribute('metadata_document_fetched_at')->getTimestamp())->toBe(now()->getTimestamp())
        ->and($metadata->getAttribute('metadata_document_expires_at')->getTimestamp())->toBe(now()->getTimestamp() + $retainedSeconds)
        ->and($metadata->getAttribute('metadata_document_status'))->toBe('valid')
        ->and($metadata->getAttribute('metadata_document_error'))->toBeNull()
        ->and($metadata->getAttribute('metadata_document'))->toEqual($shouldCache ? $retainedDocument : null)
        ->and($metadata->getAttribute('metadata_document_etag'))->toBe($shouldCache ? '"validator"' : null);

    $this->travel($retainedSeconds - 1)->seconds();
    expect($registry->resolve(CIMD_CLIENT_IDENTIFIER)?->getKey())->toBe($client->getKey());
})->with([
    'cache floor' => [0, true, 12],
    'origin freshness' => [20, true, 20],
    'cache ceiling' => [200, true, 30],
    'no-store' => [200, false, 12],
]);

it('applies the admission limit only to new metadata clients', function (): void {
    config()->set('mcp-oauth.registrations_global_cap', 1);
    $existing = $this->createClient();
    identifyAsMetadataClient($existing, isExpired: true);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()->with(CIMD_CLIENT_IDENTIFIER, null)
        ->andReturn(fetchedMetadata());
    $registry = app(ClientMetadataRegistryService::class);
    $newIdentifier = 'https://different-client.example/client.json';

    expect($registry->resolve($newIdentifier))->toBeNull()
        ->and(fn () => $registry->resolve($newIdentifier, canRegister: true))->toThrow(ClientMetadataUnavailableException::class)
        ->and($registry->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true)?->getKey())->toBe($existing->getKey())
        ->and(OAuthClientMetadata::query()->count())->toBe(1);
});

it('does not fetch or resolve a previously disabled CIMD client', function (bool $isPassportRevoked): void {
    $client = $this->createClient(isRevoked: $isPassportRevoked);
    $metadata = identifyAsMetadataClient($client, isExpired: true);

    if (! $isPassportRevoked) {
        $metadata->update(['revoked_at' => now()]);
    }

    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');
    $registry = app(ClientMetadataRegistryService::class);

    expect($registry->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true))->toBeNull()
        ->and($registry->findForRevocation(CIMD_CLIENT_IDENTIFIER))->toBeNull();
})->with(['Passport client revoked' => true, 'OAuth metadata revoked' => false]);

it('still finds a CIMD client for revocation while CIMD is switched off', function (): void {
    $client = $this->createClient();
    identifyAsMetadataClient($client);
    $this->app->instance(ClientMetadataDocumentSwitchContract::class, new FakeClientMetadataDocumentSwitch(isEnabled: false));
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');
    $registry = app(ClientMetadataRegistryService::class);

    expect($registry->resolve(CIMD_CLIENT_IDENTIFIER))->toBeNull()
        ->and($registry->findForRevocation(CIMD_CLIENT_IDENTIFIER)?->getKey())->toBe($client->getKey());
});

it('rechecks a cached client against current host restrictions', function (string $blockedHost, bool $canRevoke): void {
    $client = $this->createClient();
    identifyAsMetadataClient($client);
    OAuthBlockedRedirectHost::query()->create(['host' => $blockedHost, 'match_mode' => 'exact']);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');
    $registry = app(ClientMetadataRegistryService::class);

    expect($registry->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true))->toBeNull()
        ->and($registry->findForRevocation(CIMD_CLIENT_IDENTIFIER)?->getKey())->toBe($canRevoke ? $client->getKey() : null);
})->with(['metadata host' => ['client.example', false], 'callback host' => ['app.example', true]]);

it('refuses refresh for a blocked document host before the sweep and after unblock (S37)', function (): void {
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    identifyAsMetadataClient($client);
    $exchange = $this->codeExchange($client, $code, ['client_id' => CIMD_CLIENT_IDENTIFIER]);
    $tokens = $this->post('/oauth/token', $exchange)->assertOk();
    $refresh = [
        'client_id' => CIMD_CLIENT_IDENTIFIER,
        'grant_type' => 'refresh_token',
        'refresh_token' => $tokens->json('refresh_token'),
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ];

    OAuthBlockedRedirectHost::query()->create(['host' => 'client.example', 'match_mode' => 'exact']);
    $this->post('/oauth/token', $refresh)->assertUnauthorized()->assertJsonPath('error', 'invalid_client');
    expect(Passport::refreshToken()->newQuery()->sole()->getAttribute('revoked'))->toBeFalse();

    $block = app(BlockRedirectHostAction::class)->execute('client.example', null, isSubdomainMatched: false);
    app(UnblockRedirectHostAction::class)->execute($block, null);

    $this->post('/oauth/token', $refresh)->assertUnauthorized()->assertJsonPath('error', 'invalid_client');
    expect(Passport::refreshToken()->newQuery()->sole()->getAttribute('revoked'))->toBeTrue();
});

it('does not recreate a client revoked while its document is fetched', function (): void {
    $client = $this->createClient();
    $metadata = identifyAsMetadataClient($client, isExpired: true);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->andReturnUsing(static function () use ($client): ClientMetadataDocumentData {
            $client->forceFill(['revoked' => true])->save();

            return fetchedMetadata();
        });
    $registry = app(ClientMetadataRegistryService::class);

    expect($registry->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true))->toBeNull()
        ->and(Passport::client()->newQuery()->count())->toBe(1)
        ->and(OAuthClientMetadata::query()->sole()->getKey())->toBe($metadata->getKey())
        ->and($client->refresh()->getAttribute('revoked'))->toBeTrue();
});

it('revalidates a cached document exactly at its deadline and preserves its validator on 304', function (int $firstAge, ?int $responseAge, ?string $missingTimestamp, int $remainingSeconds): void {
    config()->set('mcp-oauth.cimd.cache_min_seconds', 12);
    $this->freezeSecond();
    $fetcher = $this->mock(ClientMetadataDocumentFetcherContract::class);
    $fetcher->shouldReceive('fetch')->once()->with(CIMD_CLIENT_IDENTIFIER, null)->andReturn(fetchedMetadata(maxAgeSeconds: $firstAge));
    $fetcher->shouldReceive('fetch')->once()->with(CIMD_CLIENT_IDENTIFIER, '"validator"')
        ->andReturn(new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::NotModified, maxAgeSeconds: $responseAge));
    $registry = app(ClientMetadataRegistryService::class);
    $registered = $registry->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true);
    $firstMetadata = OAuthClientMetadata::query()->sole();

    if ($missingTimestamp !== null) {
        $firstMetadata->update([$missingTimestamp => null]);
    }

    $this->travel($firstAge)->seconds();
    expect($registry->resolve(CIMD_CLIENT_IDENTIFIER)?->getKey())->toBe($registered?->getKey());
    $revalidatedMetadata = OAuthClientMetadata::query()->sole();

    expect($revalidatedMetadata->getAttribute('metadata_document'))->toBe($firstMetadata->getAttribute('metadata_document'))
        ->and($revalidatedMetadata->getAttribute('metadata_document_etag'))->toBe('"validator"')
        ->and($revalidatedMetadata->getAttribute('metadata_document_fetched_at')->getTimestamp())->toBe(now()->getTimestamp())
        ->and($revalidatedMetadata->getAttribute('metadata_document_expires_at')->getTimestamp())->toBe(now()->getTimestamp() + $remainingSeconds);
})->with([
    'minimum interval' => [12, null, null, 12],
    'inherits earlier freshness' => [70, null, null, 70],
    'explicit freshness replaces earlier value' => [70, 25, null, 25],
    'older record without fetched timestamp' => [70, null, 'metadata_document_fetched_at', 12],
    'older record without expiry timestamp' => [70, null, 'metadata_document_expires_at', 12],
]);

it('rejects a not-modified response without a complete cached entry', function (string $missingField): void {
    $client = $this->createClient();
    $metadata = identifyAsMetadataClient($client, isExpired: true);
    $metadata->update([
        'metadata_document' => ['client_id' => CIMD_CLIENT_IDENTIFIER],
        'metadata_document_etag' => '"validator"',
        $missingField => null,
    ]);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->andReturn(new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::NotModified));

    expect(app(ClientMetadataRegistryService::class)->resolve(CIMD_CLIENT_IDENTIFIER))->toBeNull()
        ->and($metadata->refresh()->getAttribute('metadata_document_status'))->toBe('invalid')
        ->and($metadata->getAttribute('metadata_document_error'))->toBe('invalid_document')
        ->and($metadata->getAttribute('metadata_document_etag'))->toBeNull()
        ->and($metadata->getAttribute('metadata_document_expires_at'))->toBeNull();
})->with(['metadata_document', 'metadata_document_etag']);

it('retries cached failures at the minimum interval', function (ClientMetadataFetchStatusEnum $failureStatus): void {
    config()->set('mcp-oauth.cimd.cache_min_seconds', 12);
    $this->freezeSecond();
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->times(2)->with(CIMD_CLIENT_IDENTIFIER, null)
        ->andReturn(new ClientMetadataDocumentData($failureStatus), fetchedMetadata());
    $registry = app(ClientMetadataRegistryService::class);
    $resolve = fn (): ?Client => $registry->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true);

    for ($attempt = 0; $attempt < 2; $attempt++) {
        if ($failureStatus === ClientMetadataFetchStatusEnum::Unavailable) {
            expect($resolve)->toThrow(ClientMetadataUnavailableException::class);
        } else {
            expect($resolve())->toBeNull();
        }

        $this->travel($attempt === 0 ? 11 : 1)->seconds();
    }

    expect($resolve())->toBeInstanceOf(Client::class);
})->with([ClientMetadataFetchStatusEnum::Invalid, ClientMetadataFetchStatusEnum::Unavailable]);

it('reserves each in-flight identifier through the maximum fetch duration', function (): void {
    config()->set('mcp-oauth.cimd.cache_min_seconds', 12);
    $this->freezeSecond();
    $fetcher = $this->mock(ClientMetadataDocumentFetcherContract::class);
    $registry = app(ClientMetadataRegistryService::class);
    $anotherIdentifier = 'https://another-client.example/client.json';
    $fetcher->shouldReceive('fetch')->once()->with($anotherIdentifier, null)
        ->andReturn(fetchedMetadata(['client_id' => $anotherIdentifier]));
    $fetcher->shouldReceive('fetch')->once()->with(CIMD_CLIENT_IDENTIFIER, null)
        ->andReturnUsing(function () use ($registry, $anotherIdentifier): ClientMetadataDocumentData {
            $this->travel(30)->seconds();
            $retryKey = 'mcp-oauth:v1:cimd:'.hash('sha256', CIMD_CLIENT_IDENTIFIER);

            expect(fn () => $registry->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true))->toThrow(ClientMetadataUnavailableException::class)
                ->and($registry->resolve($anotherIdentifier, canRegister: true))->toBeInstanceOf(Client::class)
                ->and(Cache::get($retryKey))->toBe(ClientMetadataFetchStatusEnum::Unavailable->value);

            $this->travel(1)->seconds();
            expect(Cache::has($retryKey))->toBeFalse();

            return fetchedMetadata();
        });

    expect($registry->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true))->toBeInstanceOf(Client::class)
        ->and(OAuthClientMetadata::query()->count())->toBe(2);
});

it('does not reuse outbound metadata when a companion definition claims the identifier during a fetch', function (): void {
    $client = $this->createClient();
    $metadata = identifyAsMetadataClient($client, isExpired: true);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->andReturnUsing(static function () use ($metadata): ClientMetadataDocumentData {
            $metadata->update([
                'registration_source' => 'companion',
                'metadata_document_expires_at' => now()->addMinute(),
            ]);

            return fetchedMetadata(['client_name' => 'Untrusted response']);
        });

    expect(app(ClientMetadataRegistryService::class)->resolve(CIMD_CLIENT_IDENTIFIER))->toBeNull()
        ->and($metadata->refresh()->getAttribute('registration_source'))->toBe('companion')
        ->and($client->fresh()->getAttribute('name'))->toBe($client->getAttribute('name'));
});

it('keeps the registration another request updated during a fetch', function (bool $isWinnerFresh): void {
    $client = $this->createClient();
    $metadata = identifyAsMetadataClient($client, isExpired: true);
    $fetcher = $this->mock(ClientMetadataDocumentFetcherContract::class);
    $fetcher->shouldReceive('fetch')->once()->with(CIMD_CLIENT_IDENTIFIER, null)
        ->andReturnUsing(static function () use ($metadata, $isWinnerFresh): ClientMetadataDocumentData {
            $metadata->update([
                'metadata_document_status' => $isWinnerFresh ? 'valid' : 'invalid',
                'metadata_document_etag' => '"winner"',
                'metadata_document_expires_at' => $isWinnerFresh ? now()->addMinute() : null,
            ]);

            return $isWinnerFresh
                ? new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::Invalid)
                : fetchedMetadata(['client_name' => 'Later response']);
        });
    $resolved = app(ClientMetadataRegistryService::class)->resolve(CIMD_CLIENT_IDENTIFIER);

    expect($resolved?->getKey())->toBe($isWinnerFresh ? $client->getKey() : null)
        ->and($metadata->fresh()->getAttribute('metadata_document_etag'))->toBe('"winner"')
        ->and($client->fresh()->getAttribute('name'))->toBe($client->getAttribute('name'));
})->with(['updated registration' => true, 'invalidated registration' => false]);

it('reuses the winning registration after a conflicting first insert only while it is fresh', function (?bool $isWinnerFresh): void {
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()->andReturn(fetchedMetadata());
    $collision = new UniqueConstraintViolationException('fixture', 'insert into oauth_client_metadata', [], new RuntimeException('Duplicate registration'));
    $this->mock(ClientRepository::class)->shouldReceive('createAuthorizationCodeGrantClient')->once()->andThrow($collision);
    $winningClient = null;

    if ($isWinnerFresh !== null) {
        // Publish the other request's row after the failed transaction releases its locks.
        Event::listen(TransactionRolledBack::class, function () use ($isWinnerFresh, &$winningClient): void {
            $winningClient = $this->createClient();
            identifyAsMetadataClient($winningClient, isExpired: ! $isWinnerFresh);
        });
    }

    $resolve = fn (): ?Client => app(ClientMetadataRegistryService::class)->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true);

    if ($isWinnerFresh === null) {
        expect($resolve)->toThrow(UniqueConstraintViolationException::class, 'Duplicate registration');

        return;
    }

    $resolved = $resolve();
    expect($winningClient)->toBeInstanceOf(Client::class)
        ->and($resolved?->getKey())->toBe($isWinnerFresh ? $winningClient->getKey() : null)
        ->and(OAuthClientMetadata::query()->count())->toBe(1);
})->with(['fresh winner' => [true], 'expired winner' => [false], 'no winner' => [null]]);

it('enforces the redirect URI policy on fetched metadata', function (string $redirectUri, array $domains, bool $isAllowed): void {
    config()->set('mcp.redirect_domains', $domains);
    config()->set('mcp.custom_schemes', ['cursor']);
    OAuthBlockedRedirectHost::query()->create(['host' => 'blocked.example', 'match_mode' => 'exact']);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->andReturn(fetchedMetadata(['redirect_uris' => [$redirectUri]]));

    $resolved = app(ClientMetadataRegistryService::class)->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true);

    expect($resolved?->getAttribute('redirect_uris'))->toBe($isAllowed ? [$redirectUri] : null);
})->with([
    'exact byte ceiling' => ['https://app.example/'.str_repeat('p', 1004), ['https://app.example/'], true],
    'exceeds byte ceiling' => ['https://app.example/'.str_repeat('p', 1005), ['*'], false],
    'blocked host despite wildcard' => ['https://blocked.example/callback', ['*'], false],
    'different domain' => ['https://app.example.other/callback', ['https://app.example'], false],
    'configured native scheme' => ['cursor://anysphere.cursor-retrieval/oauth/callback', ['https://app.example'], true],
    'IPv4 with localhost policy' => ['http://127.0.0.1:31415/callback', ['http://localhost'], true],
    'IPv4 with IPv6 loopback policy' => ['http://127.0.0.1:31415/callback', ['http://[::1]'], true],
    'IPv6 with IPv4 loopback policy' => ['http://[::1]:31415/callback', ['http://127.0.0.1/'], true],
    'loopback with unrelated policy' => ['http://127.0.0.1:31415/callback', ['https://app.example'], false],
    'loopback allowed by wildcard' => ['http://[::1]:31415/callback', ['*'], true],
    'insecure non-loopback' => ['http://app.example/callback', ['*'], false],
]);

it('uses the document host when its supplied display name is unsuitable', function (mixed $clientName, string $expectedName): void {
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->andReturn(fetchedMetadata(['client_name' => $clientName, 'redirect_uris' => array_fill(0, 10, AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI)]));

    $resolved = app(ClientMetadataRegistryService::class)->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true);

    expect($resolved?->getAttribute('name'))->toBe($expectedName);
})->with([
    'integer' => [1024, 'client.example'],
    'empty' => ['', 'client.example'],
    'only spaces' => [' ', 'client.example'],
    'control character' => ["Example\nclient", 'client.example'],
    'Hangul fillers only' => ["\u{3164}\u{3164}", 'client.example'],
    'variation selectors only' => ["\u{FE0F}\u{FE0E}", 'client.example'],
    'blank braille pattern only' => ["\u{2800}", 'client.example'],
    'name at limit' => [str_repeat('n', 255), str_repeat('n', 255)],
    'too long' => [str_repeat('n', 256), 'client.example'],
]);

it('revokes through the grant store and the audit log when a refreshed document changes its callbacks', function (): void {
    $this->app->instance(AuditLoggerContract::class, $auditLogger = new FakeAuditLogger);
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    $tokens = $this->post('/oauth/token', $this->codeExchange($client, $code))->assertOk();

    $metadata = identifyAsMetadataClient($client, isExpired: true);
    $bearerRequest = Request::create('/mcp', server: ['HTTP_AUTHORIZATION' => 'Bearer '.$tokens->json('access_token')]);
    $authenticator = app(AccessTokenAuthenticator::class);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->andReturn(fetchedMetadata(['redirect_uris' => ['https://app.example/changed-callback']]));

    expect($authenticator->authenticate($bearerRequest))->toBeInstanceOf(GrantRecordData::class);
    $this->app->instance(ClientMetadataDocumentSwitchContract::class, new FakeClientMetadataDocumentSwitch(isEnabled: false));
    expect($authenticator->authenticate($bearerRequest))->toBeInstanceOf(AuthorizationDecisionData::class);
    $this->enableClientMetadataDocuments();
    $metadata->update(['metadata_document_status' => 'invalid']);
    expect($authenticator->authenticate($bearerRequest))->toBeInstanceOf(AuthorizationDecisionData::class);
    $metadata->update(['metadata_document_status' => 'valid']);
    $auditLogger->entries = [];

    $this->get(metadataAuthorizeUrl())->assertBadRequest();

    expect(Passport::token()->newQuery()->sole()->getAttribute('revoked'))->toBeTrue()
        ->and(Passport::refreshToken()->newQuery()->sole()->getAttribute('revoked'))->toBeTrue()
        ->and($this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey()))->toBeNull()
        ->and(array_column($auditLogger->entries, 'event'))->toBe(['oauth_cimd_credentials_revoked'])
        ->and($auditLogger->entries[0]['properties'])->toBe(['client_id' => $client->getKey(), 'cause' => 'metadata_document_changed'])
        ->and($authenticator->authenticate($bearerRequest))->toBeInstanceOf(AuthorizationDecisionData::class);
});

it('suspends without revoking when a refetch is refused, and resumes on the next valid document', function (ClientMetadataDocumentData $refused): void {
    config()->set('mcp-oauth.cimd.cache_min_seconds', 12);
    $this->freezeSecond();
    $this->app->instance(AuditLoggerContract::class, $auditLogger = new FakeAuditLogger);
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    $tokens = $this->post('/oauth/token', $this->codeExchange($client, $code))->assertOk();
    $metadata = identifyAsMetadataClient($client, isExpired: true);
    $bearerRequest = Request::create('/mcp', server: ['HTTP_AUTHORIZATION' => 'Bearer '.$tokens->json('access_token')]);
    $authenticator = app(AccessTokenAuthenticator::class);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->times(3)->andReturn(
        $refused,
        new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::Unavailable),
        fetchedMetadata(['grant_types' => ['authorization_code', 'refresh_token']]),
    );
    $auditLogger->entries = [];
    $registry = app(ClientMetadataRegistryService::class);

    expect($registry->resolve(CIMD_CLIENT_IDENTIFIER))->toBeNull()
        ->and($metadata->refresh()->getAttribute('metadata_document_status'))->toBe('invalid')
        ->and($authenticator->authenticate($bearerRequest))->toBeInstanceOf(AuthorizationDecisionData::class)
        ->and(Passport::token()->newQuery()->sole()->getAttribute('revoked'))->toBeFalse()
        ->and(Passport::refreshToken()->newQuery()->sole()->getAttribute('revoked'))->toBeFalse()
        ->and($this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey()))->not->toBeNull()
        ->and($auditLogger->entries)->toBe([]);

    // An outage keeps the suspension (and its 503) until a valid document arrives.
    $this->travel(12)->seconds();

    expect(fn () => $registry->resolve(CIMD_CLIENT_IDENTIFIER))->toThrow(ClientMetadataUnavailableException::class)
        ->and($metadata->refresh()->getAttribute('metadata_document_status'))->toBe('invalid')
        ->and($authenticator->authenticate($bearerRequest))->toBeInstanceOf(AuthorizationDecisionData::class);

    $this->travel(12)->seconds();

    expect($registry->resolve(CIMD_CLIENT_IDENTIFIER)?->getKey())->toBe($client->getKey())
        ->and($metadata->refresh()->getAttribute('metadata_document_status'))->toBe('valid')
        ->and($authenticator->authenticate($bearerRequest))->toBeInstanceOf(GrantRecordData::class);
})->with([
    'non-200 status' => fn (): ClientMetadataDocumentData => new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::Invalid),
    'fetched but invalid' => fn (): ClientMetadataDocumentData => fetchedMetadata(['token_endpoint_auth_method' => 'client_secret_basic']),
]);

it('revokes every credential when a refetched document names another client_id', function (): void {
    $this->app->instance(AuditLoggerContract::class, $auditLogger = new FakeAuditLogger);
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    $this->post('/oauth/token', $this->codeExchange($client, $code))->assertOk();
    $metadata = identifyAsMetadataClient($client, isExpired: true);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->andReturn(fetchedMetadata(['client_id' => 'https://other.example/client']));
    $auditLogger->entries = [];

    expect(app(ClientMetadataRegistryService::class)->resolve(CIMD_CLIENT_IDENTIFIER))->toBeNull()
        ->and($metadata->refresh()->getAttribute('metadata_document_status'))->toBe('invalid')
        ->and(Passport::token()->newQuery()->sole()->getAttribute('revoked'))->toBeTrue()
        ->and(Passport::refreshToken()->newQuery()->sole()->getAttribute('revoked'))->toBeTrue()
        ->and($this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey()))->toBeNull()
        ->and($auditLogger->entries[0]['properties'] ?? null)
        ->toBe(['client_id' => $client->getKey(), 'cause' => 'metadata_document_client_id_mismatch']);
});

it('revokes the previous credentials when refreshed metadata removes the refresh grant', function (): void {
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    $this->post('/oauth/token', $this->codeExchange($client, $code))->assertOk();
    identifyAsMetadataClient($client, isExpired: true);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->andReturn(fetchedMetadata(['grant_types' => ['authorization_code']]));

    $revalidated = app(ClientMetadataRegistryService::class)->resolve(CIMD_CLIENT_IDENTIFIER);

    expect($revalidated?->getKey())->toBe($client->getKey())
        ->and($revalidated->getAttribute('grant_types'))->toBe(['authorization_code'])
        ->and(Passport::token()->newQuery()->sole()->getAttribute('revoked'))->toBeTrue()
        ->and(Passport::refreshToken()->newQuery()->sole()->getAttribute('revoked'))->toBeTrue();
});

it('refuses client authentication before processing a public metadata client code', function (string $unsupportedParameter): void {
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    identifyAsMetadataClient($client);
    $exchange = $this->codeExchange($client, $code, ['client_id' => CIMD_CLIENT_IDENTIFIER]);

    $this->post('/oauth/token', [...$exchange, $unsupportedParameter => 'unsupported'])
        ->assertUnauthorized()->assertJsonPath('error', 'invalid_client');
    $this->post('/oauth/token', $exchange)->assertOk();
})->with(['client_secret', 'client_assertion', 'client_assertion_type']);

it('rejects a grant type outside the protocol before checking its resource', function (): void {
    $this->post('/oauth/token', ['grant_type' => 'client_credentials'])
        ->assertBadRequest()->assertJsonPath('error', 'unsupported_grant_type');
});

it('returns 503 at the token endpoint while a known metadata client is unavailable', function (): void {
    $client = $this->createClient();
    identifyAsMetadataClient($client, isExpired: true);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->andReturn(new ClientMetadataDocumentData(ClientMetadataFetchStatusEnum::Unavailable));

    $this->post('/oauth/token', [
        'client_id' => CIMD_CLIENT_IDENTIFIER,
        'grant_type' => 'refresh_token',
        'refresh_token' => 'test-refresh-token',
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ])->assertServiceUnavailable()->assertJsonPath('error', 'temporarily_unavailable');
});

it('refuses a code exchange against a callback absent from the current document registration', function (): void {
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    identifyAsMetadataClient($client);
    $client->forceFill(['redirect_uris' => ['https://app.example/new-callback']])->save();

    $this->post('/oauth/token', $this->codeExchange($client, $code, ['client_id' => CIMD_CLIENT_IDENTIFIER]))
        ->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
    expect(Passport::token()->newQuery()->exists())->toBeFalse();
});

it('limits new metadata registrations per address without charging existing clients', function (): void {
    $this->freezeTime();
    config()->set('mcp-oauth.registrations_per_day', 1);
    $secondIdentifier = 'https://other.example/oauth-client.json';
    $fetcher = $this->mock(ClientMetadataDocumentFetcherContract::class);
    $fetcher->shouldReceive('fetch')->once()->with(CIMD_CLIENT_IDENTIFIER, null)->andReturn(fetchedMetadata());
    $fetcher->shouldReceive('fetch')->once()->with($secondIdentifier, null)->andReturn(fetchedMetadata(['client_id' => $secondIdentifier]));
    $this->actingAs($this->createUser());

    $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.10'])
        ->get(metadataAuthorizeUrl(), ['X-Inertia' => 'true'])->assertOk();
    $this->get(metadataAuthorizeUrl(), ['X-Inertia' => 'true'])->assertOk();

    $quotaKey = 'mcp-oauth:v1:cimd-registration:198.51.100.10';
    expect(RateLimiter::attempts($quotaKey))->toBe(1)
        ->and(RateLimiter::availableIn($quotaKey))->toBe(86_400);

    $this->get(metadataAuthorizeUrl($secondIdentifier))
        ->assertTooManyRequests()
        ->assertHeader('Retry-After', '86400')
        ->assertHeader('RateLimit-Policy', '"mcp-oauth-cimd-registration";q=1;w=86400')
        ->assertHeader('RateLimit', '"mcp-oauth-cimd-registration";a=0;w=86400')
        ->assertJsonPath('error', 'temporarily_unavailable');
    // A browser sees the product's error page with the same limit headers.
    $this->withExceptionHandling()->get(metadataAuthorizeUrl($secondIdentifier), ['Sec-Fetch-Dest' => 'document'])
        ->assertTooManyRequests()
        ->assertHeader('Content-Type', 'text/html; charset=utf-8')
        ->assertHeader('Retry-After', '86400')
        ->assertHeader('RateLimit', '"mcp-oauth-cimd-registration";a=0;w=86400');

    $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.10'])
        ->get(metadataAuthorizeUrl($secondIdentifier), ['X-Inertia' => 'true'])->assertOk();
});

it('rechecks registration capacity after a metadata document was fetched', function (): void {
    config()->set('mcp-oauth.registrations_global_cap', 1);
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->once()
        ->andReturnUsing(function () {
            $this->createClient();

            return fetchedMetadata();
        });

    expect(fn () => app(ClientMetadataRegistryService::class)->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true))
        ->toThrow(ClientMetadataUnavailableException::class)
        ->and(Passport::client()->newQuery()->count())->toBe(1);
});

it('releases the CIMD fetch reservation when registration capacity is busy', function (): void {
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldReceive('fetch')->andReturn(fetchedMetadata());
    $this->freezeTime();
    $lock = Cache::lock('mcp-oauth:v1:registration-capacity', 30);
    expect($lock->get())->toBeTrue();
    Sleep::fake(syncWithCarbon: true);
    $registry = app(ClientMetadataRegistryService::class);

    try {
        expect(fn () => $registry->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true))
            ->toThrow(ClientMetadataUnavailableException::class)
            ->and(OAuthClientMetadata::query()->count())->toBe(0)
            ->and(Cache::has('mcp-oauth:v1:cimd:'.hash('sha256', CIMD_CLIENT_IDENTIFIER)))->toBeFalse();
    } finally {
        Sleep::fake(false);
        $lock->release();
    }

    expect($registry->resolve(CIMD_CLIENT_IDENTIFIER, canRegister: true))->toBeInstanceOf(Client::class);
});
