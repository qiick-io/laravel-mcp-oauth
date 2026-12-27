<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Events\TransactionBeginning;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Actions\BlockClientAction;
use Qiick\McpOAuth\Actions\BlockRedirectHostAction;
use Qiick\McpOAuth\Actions\BulkBlockClientsAction;
use Qiick\McpOAuth\Actions\ReassignClientOrganisationAction;
use Qiick\McpOAuth\Actions\RevokeCimdClientsAction;
use Qiick\McpOAuth\Actions\UnblockRedirectHostAction;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\ClientMetadataDocumentFetcherContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpClientBlockedEvent;
use Qiick\McpOAuth\Events\McpRedirectHostBlockedEvent;
use Qiick\McpOAuth\Events\McpRedirectHostUnblockedEvent;
use Qiick\McpOAuth\McpOAuthAdminRoutes;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\RedirectUriGuard;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Testing\FakeAuditLogger;
use Qiick\McpOAuth\Testing\FakeGrantStore;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\TestUser;

uses(AuthorizeFlowTestCase::class);

const UNKNOWN_CLIENT_ID = '0195f0a0-0000-7000-8000-00000000dead';

/**
 * Admin block actions: blocking a client
 * revokes it and every credential it holds in one transaction; blocking a
 * host writes the row, then blocks each matching client in chunks.
 */

/**
 * A client with a live grant and, bound to it, an access token, its refresh
 * token and an auth code never exchanged: the rows consent and the token
 * endpoint write.
 *
 * @return array{client: Client, user: TestUser}
 */
function clientWithCredentials(AuthorizeFlowTestCase $testCase): array
{
    $client = $testCase->createClient();
    $user = (new ReflectionMethod($testCase, 'createUser'))->invoke($testCase);
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), (string) $user->getKey(), false, ['mcp:read'], new DateTimeImmutable, null);
    $testCase->grantStore()->seed($grant);
    $accessTokenId = Str::random(80);
    $owner = ['user_id' => $user->getKey(), 'client_id' => $client->getKey(), 'scopes' => '["mcp:use"]', 'revoked' => false, 'expires_at' => now()->addHour()];

    DB::table('oauth_access_tokens')->insert([...$owner, 'id' => $accessTokenId, 'grant_binding_id' => $grant->id, 'audience' => AuthorizeFlowTestCase::RESOURCE, 'created_at' => now(), 'updated_at' => now()]);
    DB::table('oauth_refresh_tokens')->insert(['id' => Str::random(80), 'access_token_id' => $accessTokenId, 'revoked' => false, 'expires_at' => now()->addDays(30)]);
    DB::table('oauth_auth_codes')->insert([...$owner, 'id' => Str::random(80)]);

    return ['client' => $client, 'user' => $user];
}

function isClientRevoked(Client $client): bool
{
    return (bool) Passport::client()->newQuery()->whereKey($client->getKey())->value('revoked');
}

function isClientFullyRevoked(Client $client): bool
{
    return isClientRevoked($client) && areClientCredentialsRevoked($client);
}

function areClientCredentialsRevoked(Client $client): bool
{
    $clientId = (string) $client->getKey();
    $accessTokenIds = DB::table('oauth_access_tokens')->where('client_id', $clientId)->pluck('id');

    return $accessTokenIds->isNotEmpty()
        && DB::table('oauth_access_tokens')->where('client_id', $clientId)->where('revoked', false)->doesntExist()
        && DB::table('oauth_refresh_tokens')->whereIn('access_token_id', $accessTokenIds)->where('revoked', false)->doesntExist()
        && DB::table('oauth_auth_codes')->where('client_id', $clientId)->where('revoked', false)->doesntExist();
}

beforeEach(function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
});

it('blocks a client: revokes it, its grants, tokens and codes, and marks its metadata', function (): void {
    Event::fake([McpClientBlockedEvent::class]);
    ['client' => $client, 'user' => $user] = clientWithCredentials($this);
    ['client' => $otherClient] = clientWithCredentials($this);
    $admin = $this->createUser();

    app(BlockClientAction::class)->execute($client, $admin);

    $metadata = OAuthClientMetadata::query()->where('client_id', $client->getKey())->sole();

    expect(isClientFullyRevoked($client))->toBeTrue()
        ->and(GrantBindingsService::query()->where('client_id', $client->getKey())->sole()->revoked_at)->not->toBeNull()
        ->and(GrantBindingsService::query()->where('client_id', $otherClient->getKey())->sole()->revoked_at)->toBeNull()
        ->and(DB::table('oauth_access_tokens')->where('client_id', $otherClient->getKey())->where('revoked', false)->exists())->toBeTrue()
        ->and($this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey()))->toBeNull()
        ->and(collect($this->grantStore()->revocations)->pluck('reason')->unique()->all())->toBe([RevocationReasonEnum::Admin])
        ->and($metadata->revoked_at)->not->toBeNull()
        ->and($metadata->revocation_reason)->toBe('admin');

    Event::assertDispatched(McpClientBlockedEvent::class, static fn (McpClientBlockedEvent $event): bool => $event->clientId === (string) $client->getKey()
        && $event->actorIdentifier === hash_hmac('sha256', 'mcp-oauth:access-token-subject:'.((string) $admin->getKey()), (string) config('app.key')));
});

it('bulk blocks each listed client and ignores unknown or already revoked ones (S40)', function (): void {
    Event::fake([McpClientBlockedEvent::class]);
    ['client' => $firstClient] = clientWithCredentials($this);
    ['client' => $secondClient] = clientWithCredentials($this);
    ['client' => $untouchedClient] = clientWithCredentials($this);
    $revokedClient = $this->createClient(isRevoked: true);

    app(BulkBlockClientsAction::class)->execute(
        [(string) $firstClient->getKey(), (string) $secondClient->getKey(), (string) $revokedClient->getKey(), (string) Str::uuid7()],
        null,
    );

    expect(isClientFullyRevoked($firstClient))->toBeTrue()
        ->and(isClientFullyRevoked($secondClient))->toBeTrue()
        ->and(DB::table('oauth_access_tokens')->where('client_id', $untouchedClient->getKey())->where('revoked', false)->exists())->toBeTrue();

    Event::assertDispatchedTimes(McpClientBlockedEvent::class, 2);
});

it('revokes all fetched CIMD credentials while CIMD is off and lets the client authorize again', function (): void {
    Event::fake([McpClientBlockedEvent::class]);
    $this->app->instance(AuditLoggerContract::class, $auditLogger = new FakeAuditLogger);
    ['client' => $firstClient, 'user' => $firstUser] = clientWithCredentials($this);
    ['client' => $secondClient] = clientWithCredentials($this);
    ['client' => $dcrClient] = clientWithCredentials($this);
    ['client' => $companionClient] = clientWithCredentials($this);

    $identifier = 'https://client.example/oauth-client.json';
    $firstMetadata = OAuthClientMetadata::query()->where('client_id', $firstClient->getKey())->sole();
    $firstMetadata->update([
        'registration_source' => 'cimd',
        'metadata_document_url' => $identifier,
        'metadata_document_url_digest' => 'sha256:'.hash('sha256', $identifier),
        'metadata_document_status' => 'valid',
        'metadata_document_expires_at' => now()->addMinutes(5),
    ]);
    $originalMetadata = $firstMetadata->refresh()->getRawOriginal();
    OAuthClientMetadata::query()->where('client_id', $secondClient->getKey())
        ->update(['registration_source' => 'cimd']);
    OAuthClientMetadata::query()->where('client_id', $companionClient->getKey())
        ->update(['registration_source' => 'companion']);

    $this->artisan('mcp-oauth:revoke-cimd-clients')->expectsOutput('Processed credential revocation for 2 CIMD clients.')->assertSuccessful();

    expect(areClientCredentialsRevoked($firstClient))->toBeTrue()
        ->and(areClientCredentialsRevoked($secondClient))->toBeTrue()
        ->and($this->grantStore()->activeFor((string) $firstClient->getKey(), (string) $firstUser->getKey()))->toBeNull()
        ->and(GrantBindingsService::query()->where('client_id', $firstClient->getKey())->sole()->revoked_at)->not->toBeNull()
        ->and(isClientRevoked($firstClient))->toBeFalse()
        ->and(isClientRevoked($secondClient))->toBeFalse()
        ->and($firstMetadata->refresh()->getRawOriginal())->toBe($originalMetadata)
        ->and(isClientRevoked($dcrClient))->toBeFalse()
        ->and(isClientRevoked($companionClient))->toBeFalse()
        ->and(areClientCredentialsRevoked($dcrClient))->toBeFalse()
        ->and(areClientCredentialsRevoked($companionClient))->toBeFalse()
        ->and(array_column($auditLogger->entries, 'event'))->toBe(['oauth_cimd_credentials_revoked', 'oauth_cimd_credentials_revoked'])
        ->and(array_column($auditLogger->entries, 'properties'))->toEqualCanonicalizing([
            ['client_id' => $firstClient->getKey(), 'cause' => 'operator'],
            ['client_id' => $secondClient->getKey(), 'cause' => 'operator'],
        ]);

    Event::assertNotDispatched(McpClientBlockedEvent::class);

    $this->enableClientMetadataDocuments();
    $this->mock(ClientMetadataDocumentFetcherContract::class)->shouldNotReceive('fetch');
    $page = $this->actingAs($firstUser)
        ->get($this->authorizeUrl($firstClient, ['client_id' => $identifier]), ['X-Inertia' => 'true'])
        ->assertOk();
    $approval = $this->post('/oauth/authorize', [
        'auth_token' => $page->json('props.authToken'),
        'scopes' => ['mcp:read'],
        'role' => 'editor',
        'resources' => ['news'],
    ])->assertRedirectContains('code=');
    parse_str((string) parse_url((string) $approval->headers->get('Location'), PHP_URL_QUERY), $redirect);

    $this->post('/oauth/token', $this->codeExchange($firstClient, $redirect['code'], ['client_id' => $identifier]))
        ->assertOk()->assertJsonStructure(['access_token', 'refresh_token']);
});

it('refuses the incident sweep while live CIMD is on', function (): void {
    $this->enableClientMetadataDocuments();
    ['client' => $client, 'user' => $user] = clientWithCredentials($this);
    OAuthClientMetadata::query()->where('client_id', $client->getKey())->update(['registration_source' => 'cimd']);

    $this->artisan('mcp-oauth:revoke-cimd-clients')
        ->expectsOutput('Switch CIMD off in the product admin settings before revoking its credentials.')
        ->assertFailed();

    expect($client->tokens()->sole()->getAttribute('revoked'))->toBeFalse()
        ->and($this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey()))->not->toBeNull();
});

it('skips a registration that became ineligible after the incident sweep selected it', function (bool $wasReclassified): void {
    ['client' => $client] = clientWithCredentials($this);
    OAuthClientMetadata::query()->where('client_id', $client->getKey())->update(['registration_source' => 'cimd']);

    Event::listen(TransactionBeginning::class, static function () use ($client, $wasReclassified): void {
        OAuthClientMetadata::query()->where('client_id', $client->getKey())->update(
            $wasReclassified ? ['registration_source' => 'companion'] : ['revoked_at' => now()],
        );
    });

    expect(app(RevokeCimdClientsAction::class)->execute())->toBe(0)
        ->and(areClientCredentialsRevoked($client))->toBeFalse();
})->with(['reclassified' => true, 'revoked' => false]);

it('blocks a host and its subdomains, normalised to ASCII, and blocks the clients that redirect there', function (): void {
    Event::fake([McpRedirectHostBlockedEvent::class, McpClientBlockedEvent::class]);
    $hostClient = $this->createClient(['https://xn--bcher-kva.example/callback']);
    $subdomainClient = $this->createClient(['https://app.xn--bcher-kva.example/callback']);
    $otherClient = $this->createClient(['https://other.example/callback/io.github.acme%2Fserver']);
    ['client' => $productClient] = clientWithCredentials($this);
    $productClient->forceFill(['redirect_uris' => ['https://xn--bcher-kva.example/callback']])->save();
    OAuthClientMetadata::query()->where('client_id', $productClient->getKey())->delete();
    $admin = $this->createUser();

    $blockedHost = app(BlockRedirectHostAction::class)->execute('Bücher.example', $admin, isSubdomainMatched: true, reason: 'Phishing');

    expect($blockedHost->host)->toBe('xn--bcher-kva.example')
        ->and($blockedHost->getAttribute('host_original'))->toBe('Bücher.example')
        ->and($blockedHost->match_mode)->toBe('host_and_subdomains')
        ->and($blockedHost->getAttribute('reason'))->toBe('Phishing')
        ->and($blockedHost->getAttribute('created_by'))->toBe($admin->getKey())
        ->and(isClientRevoked($hostClient))->toBeTrue()
        ->and(isClientRevoked($subdomainClient))->toBeTrue()
        ->and(isClientRevoked($otherClient))->toBeFalse()
        ->and(isClientRevoked($productClient))->toBeFalse()
        ->and(DB::table('oauth_access_tokens')->where('client_id', $productClient->getKey())->value('revoked'))->toBeIn([false, 0]);

    Event::assertDispatched(McpRedirectHostBlockedEvent::class, static fn (McpRedirectHostBlockedEvent $event): bool => $event->host === 'xn--bcher-kva.example'
        && $event->actorIdentifier === hash_hmac('sha256', 'mcp-oauth:access-token-subject:'.((string) $admin->getKey()), (string) config('app.key')));
});

it('blocks only the host itself in exact mode, and once however often it is blocked', function (): void {
    $hostClient = $this->createClient(['https://app.example/callback']);
    $subdomainClient = $this->createClient(['https://login.app.example/callback']);

    app(BlockRedirectHostAction::class)->execute('app.example', null, isSubdomainMatched: false);
    app(BlockRedirectHostAction::class)->execute('app.example.', null, isSubdomainMatched: false);

    expect(OAuthBlockedRedirectHost::query()->where('host', 'app.example')->sole()->match_mode)->toBe('exact')
        ->and(isClientRevoked($hostClient))->toBeTrue()
        ->and(isClientRevoked($subdomainClient))->toBeFalse();
});

it('blocks every matching client across more than one chunk (S39)', function (): void {
    config()->set('mcp-oauth.host_block_chunk_size', 2);
    $matchingClients = array_map(fn (): Client => $this->createClient(['https://app.example/callback']), range(1, 5));
    $otherClient = $this->createClient(['https://other.example/callback']);

    app(BlockRedirectHostAction::class)->execute('app.example', null, isSubdomainMatched: true);

    foreach ($matchingClients as $matchingClient) {
        expect(isClientRevoked($matchingClient))->toBeTrue();
    }

    expect(isClientRevoked($otherClient))->toBeFalse();
});

it('refuses a host that does not normalise', function (string $host): void {
    expect(fn () => app(BlockRedirectHostAction::class)->execute($host, null, isSubdomainMatched: true))
        ->toThrow(InvalidArgumentException::class);

    expect(OAuthBlockedRedirectHost::query()->count())->toBe(0);
})->with([
    'empty' => [' '],
    'an underscore' => ['bad_host.example'],
]);

it('unblocks a host: the row goes, revoked clients stay revoked', function (): void {
    Event::fake([McpRedirectHostUnblockedEvent::class]);
    // The registered redirect URI is on app.example.
    ['client' => $hostClient] = clientWithCredentials($this);
    $blockedHost = app(BlockRedirectHostAction::class)->execute('app.example', null, isSubdomainMatched: true);
    $admin = $this->createUser();

    app(UnblockRedirectHostAction::class)->execute($blockedHost, $admin);

    expect(OAuthBlockedRedirectHost::query()->count())->toBe(0)
        ->and(isClientFullyRevoked($hostClient))->toBeTrue();

    Event::assertDispatched(McpRedirectHostUnblockedEvent::class, static fn (McpRedirectHostUnblockedEvent $event): bool => $event->host === 'app.example'
        && $event->actorIdentifier === hash_hmac('sha256', 'mcp-oauth:access-token-subject:'.((string) $admin->getKey()), (string) config('app.key')));
});

// --- Admin routes ----------------------------------------------------------------------------

/**
 * The product mounts the admin routes inside its own admin middleware; the
 * test's permission middleware lets only the user named `admin@` through.
 */
function registerAdminRoutes(): void
{
    Route::aliasMiddleware('test-admin', static function ($request, Closure $next) {
        abort_unless($request->user()?->getAttribute('is_admin') === true, 403);

        return $next($request);
    });

    Route::middleware(['web', 'auth'])->group(static fn () => McpOAuthAdminRoutes::register('test-admin'));
}

function adminUser(AuthorizeFlowTestCase $testCase): TestUser
{
    $admin = (new ReflectionMethod($testCase, 'createUser'))->invoke($testCase);
    $admin->setAttribute('is_admin', true);

    return $admin;
}

it('returns 404 for a malformed client or blocked-host id on admin routes', function (): void {
    registerAdminRoutes();
    $this->actingAs(adminUser($this));

    $this->postJson('/mcp-oauth-clients/invalid-uuid/block')->assertNotFound();
    $this->deleteJson('/mcp-oauth-clients/blocked-hosts/invalid-uuid')->assertNotFound();
});

it('refuses an admin write without the CSRF token once the web group\'s CSRF check is active', function (): void {
    registerAdminRoutes();
    $unusedClient = $this->createClient();
    $unusedClient->forceFill(['created_at' => now()->subHours(25)])->save();
    // Laravel skips the CSRF check while the environment is `testing`.
    $this->app['env'] = 'local';

    try {
        $this->actingAs(adminUser($this))->post('/mcp-oauth-clients/prune-unused')->assertStatus(419);
    } finally {
        $this->app['env'] = 'testing';
    }

    expect(Client::query()->whereKey($unusedClient->getKey())->exists())->toBeTrue();
});

it('prunes unused clients from the admin route, for an admin only', function (): void {
    registerAdminRoutes();
    $unusedClient = $this->createClient();
    $unusedClient->forceFill(['created_at' => now()->subHours(25)])->save();
    $freshClient = $this->createClient();

    $this->actingAs($this->createUser())->postJson('/mcp-oauth-clients/prune-unused')->assertForbidden();

    $this->actingAs(adminUser($this))->postJson('/mcp-oauth-clients/prune-unused')
        ->assertOk()
        ->assertExactJson(['prunedClientCount' => 1]);

    expect(Client::query()->whereKey($unusedClient->getKey())->exists())->toBeFalse()
        ->and(Client::query()->whereKey($freshClient->getKey())->exists())->toBeTrue();

    $this->actingAs(adminUser($this))->from('/admin/clients')->post('/mcp-oauth-clients/prune-unused')->assertRedirect('/admin/clients');
});

it('lists package clients and blocked hosts for an admin only', function (): void {
    registerAdminRoutes();
    ['client' => $client] = clientWithCredentials($this);
    // Two redirect URIs on one host and one on another: each host listed once.
    $this->createClient(['https://other.example/callback', 'https://other.example/second', 'https://third.example/callback']);
    app(BlockRedirectHostAction::class)->execute('blocked.example', null, isSubdomainMatched: false, reason: 'Spam');

    $this->actingAs($this->createUser())->getJson('/mcp-oauth-clients')->assertForbidden();

    $response = $this->actingAs(adminUser($this))->getJson('/mcp-oauth-clients')->assertOk();

    expect($response->json('clients.data'))->toHaveCount(2)
        ->and(collect($response->json('clients.data'))->firstWhere('id', (string) $client->getKey()))->toMatchArray([
            'name' => 'Cursor',
            'redirectHosts' => ['app.example'],
            'isRevoked' => false,
            'hasEverAuthorized' => true,
        ])
        ->and(collect($response->json('clients.data'))->firstWhere('name', 'Cursor')['createdAt'])->toMatch('/^\d{4}-\d{2}-\d{2}T/')
        ->and(collect($response->json('clients.data'))->pluck('redirectHosts')->all())->toContain(['other.example', 'third.example'])
        ->and($response->json('blockedHosts'))->toBeList()
        ->and($response->json('blockedHosts.0'))->toMatchArray([
            'host' => 'blocked.example',
            'matchMode' => 'exact',
            'reason' => 'Spam',
            'expiresAt' => null,
        ])
        ->and($response->json('blockedHosts.0.createdAt'))->toMatch('/^\d{4}-\d{2}-\d{2}T/')
        ->and($response->json('blockedHosts.0.id'))->toBeString();
});

it('lists clients 50 to a page', function (): void {
    registerAdminRoutes();
    array_map(fn (): Client => $this->createClient(), range(1, 51));

    $response = $this->actingAs(adminUser($this))->getJson('/mcp-oauth-clients?page=2')->assertOk();

    expect($response->json('clients.total'))->toBe(51)
        ->and($response->json('clients.per_page'))->toBe(50)
        ->and($response->json('clients.data'))->toHaveCount(1);
});

it('blocks, bulk blocks, blocks a host and unblocks it through the admin routes', function (): void {
    registerAdminRoutes();
    $admin = adminUser($this);
    ['client' => $client] = clientWithCredentials($this);
    ['client' => $bulkClient] = clientWithCredentials($this);

    $this->actingAs($admin)->postJson("/mcp-oauth-clients/{$client->getKey()}/block")->assertNoContent();
    $this->actingAs($admin)->postJson('/mcp-oauth-clients/bulk-block', ['client_ids' => [(string) $bulkClient->getKey()]])->assertNoContent();
    $this->actingAs($admin)->postJson('/mcp-oauth-clients/blocked-hosts', ['host' => 'Evil.example', 'match_mode' => 'exact', 'reason' => 'Phishing'])->assertNoContent();

    $blockedHost = OAuthBlockedRedirectHost::query()->sole();

    expect(isClientFullyRevoked($client))->toBeTrue()
        ->and(isClientFullyRevoked($bulkClient))->toBeTrue()
        ->and($blockedHost->host)->toBe('evil.example')
        ->and($blockedHost->match_mode)->toBe('exact')
        ->and($blockedHost->getAttribute('reason'))->toBe('Phishing');

    // A null match mode and reason are allowed: subdomains blocked, no reason.
    $this->actingAs($admin)->postJson('/mcp-oauth-clients/blocked-hosts', ['host' => 'spam.example', 'match_mode' => null, 'reason' => null])->assertNoContent();

    expect(OAuthBlockedRedirectHost::query()->where('host', 'spam.example')->sole()->match_mode)->toBe('host_and_subdomains');

    $this->actingAs($admin)->deleteJson("/mcp-oauth-clients/blocked-hosts/{$blockedHost->public_id}")->assertNoContent();

    expect(OAuthBlockedRedirectHost::query()->where('host', 'evil.example')->exists())->toBeFalse();

    // A browser (or Inertia) form post goes back to the page.
    $this->actingAs($admin)->from('/admin/clients')->post("/mcp-oauth-clients/{$client->getKey()}/block")->assertRedirect('/admin/clients');
});

it('blocks a broad host only once confirmed, and says how many clients it revokes', function (string $host, ?string $matchMode, int $clientCount): void {
    config()->set('app.url', 'https://mcp.product.test');
    registerAdminRoutes();
    $admin = adminUser($this);
    $this->createClient(['http://127.0.0.1/callback', 'http://localhost/callback', 'http://[::1]/callback']);
    $this->createClient(['https://app.example.com/callback']);
    $this->createClient(['https://other.example.com/callback'], isRevoked: true);
    $payload = ['host' => $host, 'match_mode' => $matchMode];

    foreach ([[], ['is_confirmed' => false]] as $refused) {
        $this->actingAs($admin)->postJson('/mcp-oauth-clients/blocked-hosts', [...$payload, ...$refused])
            ->assertStatus(422)
            ->assertJsonPath('errors.is_confirmed.0', static fn (string $message): bool => str_contains($message, " revokes {$clientCount} active ".($clientCount === 1 ? 'client,' : 'clients,')));
    }

    expect(OAuthBlockedRedirectHost::query()->count())->toBe(0)
        ->and(Client::query()->where('revoked', false)->count())->toBe(2);

    $this->actingAs($admin)->postJson('/mcp-oauth-clients/blocked-hosts', [...$payload, 'is_confirmed' => true])->assertNoContent();

    expect(OAuthBlockedRedirectHost::query()->count())->toBe(1)
        ->and(Client::query()->where('revoked', false)->count())->toBe(2 - $clientCount);
})->with([
    'a top-level domain' => ['COM', null, 1],
    'loopback IPv4' => ['127.0.0.1', 'exact', 1],
    'loopback IPv6' => ['[::1]', 'exact', 1],
    'loopback name' => ['localhost', null, 1],
    'the server itself' => ['mcp.product.test', 'exact', 0],
    'a parent of the server' => ['product.test', null, 0],
]);

it('counts and revokes clients by metadata document host and retains revocation after unblock', function (string $host, string $matchMode): void {
    config()->set('app.url', 'https://mcp.product.test');
    registerAdminRoutes();
    $admin = adminUser($this);
    ['client' => $client, 'user' => $user] = clientWithCredentials($this);
    $client->forceFill(['redirect_uris' => ['http://127.0.0.1/callback']])->save();
    $metadataUrl = 'https://MCP.product.test/oauth-client.json';
    OAuthClientMetadata::query()->where('client_id', $client->getKey())->sole()->update([
        'registration_source' => 'cimd',
        'metadata_document_url' => $metadataUrl,
        'metadata_document_url_digest' => 'sha256:'.hash('sha256', $metadataUrl),
        'metadata_document_status' => 'valid',
    ]);
    $otherClient = $this->createClient(['http://127.0.0.1/callback']);
    $payload = ['host' => $host, 'match_mode' => $matchMode];

    $this->actingAs($admin)->postJson('/mcp-oauth-clients/blocked-hosts', $payload)
        ->assertUnprocessable()
        ->assertJsonPath('errors.is_confirmed.0', static fn (string $message): bool => str_contains($message, ' revokes 1 active client,'));

    $this->postJson('/mcp-oauth-clients/blocked-hosts', [...$payload, 'is_confirmed' => true])->assertNoContent();

    expect(isClientFullyRevoked($client))->toBeTrue()
        ->and(isClientRevoked($otherClient))->toBeFalse()
        ->and($this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey()))->toBeNull();

    $blockedHost = OAuthBlockedRedirectHost::query()->sole();
    $this->deleteJson("/mcp-oauth-clients/blocked-hosts/{$blockedHost->public_id}")->assertNoContent();

    expect(isClientFullyRevoked($client))->toBeTrue();
})->with([
    'exact host' => ['mcp.product.test', 'exact'],
    'parent host' => ['product.test', 'host_and_subdomains'],
]);

it('needs no confirmation for a host that is not broad', function (string $host, string $matchMode): void {
    config()->set('app.url', 'https://mcp.product.test');
    registerAdminRoutes();

    $this->actingAs(adminUser($this))->postJson('/mcp-oauth-clients/blocked-hosts', ['host' => $host, 'match_mode' => $matchMode])->assertNoContent();
})->with([
    'a single label alone' => ['intranet', 'exact'],
    'a parent of the server alone' => ['product.test', 'exact'],
    'a name that only ends like the server' => ['duct.test', 'host_and_subdomains'],
    'a subdomain of the server' => ['app.mcp.product.test', 'host_and_subdomains'],
    'an IPv6 address' => ['[2001:db8::1]', 'host_and_subdomains'],
]);

it('answers 404 for an unknown client and refuses invalid admin input with 422', function (array $request): void {
    registerAdminRoutes();
    [$method, $uri, $payload] = $request;

    $response = $this->actingAs(adminUser($this))->json($method, $uri, $payload);

    expect($response->getStatusCode())->toBe($uri === '/mcp-oauth-clients/'.UNKNOWN_CLIENT_ID.'/block' ? 404 : 422);
})->with([
    'unknown client' => [['POST', '/mcp-oauth-clients/'.UNKNOWN_CLIENT_ID.'/block', []]],
    'no client ids' => [['POST', '/mcp-oauth-clients/bulk-block', ['client_ids' => []]]],
    'client ids missing' => [['POST', '/mcp-oauth-clients/bulk-block', []]],
    'client ids an object' => [['POST', '/mcp-oauth-clients/bulk-block', ['client_ids' => ['first' => UNKNOWN_CLIENT_ID]]]],
    'a null client id' => [['POST', '/mcp-oauth-clients/bulk-block', ['client_ids' => [null]]]],
    'more than 100 ids (S40)' => [['POST', '/mcp-oauth-clients/bulk-block', ['client_ids' => array_map(static fn (): string => (string) Str::uuid7(), range(1, 101))]]],
    'duplicate ids (S40)' => [['POST', '/mcp-oauth-clients/bulk-block', ['client_ids' => [UNKNOWN_CLIENT_ID, UNKNOWN_CLIENT_ID]]]],
    'an id that is not a UUID' => [['POST', '/mcp-oauth-clients/bulk-block', ['client_ids' => ['42']]]],
    'no host' => [['POST', '/mcp-oauth-clients/blocked-hosts', []]],
    'a host that is not a string' => [['POST', '/mcp-oauth-clients/blocked-hosts', ['host' => ['app.example']]]],
    'a host over 253 characters' => [['POST', '/mcp-oauth-clients/blocked-hosts', ['host' => str_repeat('a', 63).'.'.str_repeat('b', 63).'.'.str_repeat('c', 63).'.'.str_repeat('d', 62)]]],
    'a reason that is not a string' => [['POST', '/mcp-oauth-clients/blocked-hosts', ['host' => 'app.example', 'reason' => ['spam']]]],
    'a reason over 512 characters' => [['POST', '/mcp-oauth-clients/blocked-hosts', ['host' => 'app.example', 'reason' => str_repeat('r', 513)]]],
    'a host that does not normalise' => [['POST', '/mcp-oauth-clients/blocked-hosts', ['host' => 'bad_host.example']]],
    'a confirmation that is not a boolean' => [['POST', '/mcp-oauth-clients/blocked-hosts', ['host' => 'app.example', 'is_confirmed' => 'maybe']]],
    'an unknown match mode' => [['POST', '/mcp-oauth-clients/blocked-hosts', ['host' => 'app.example', 'match_mode' => 'suffix']]],
]);

it('never blocks a Passport client the package did not register', function (): void {
    registerAdminRoutes();
    $admin = adminUser($this);
    $productClient = (new Client)->forceFill([
        'id' => (string) Str::uuid7(),
        'name' => 'Product app',
        'secret' => null,
        'redirect_uris' => ['https://app.example/callback'],
        'grant_types' => ['authorization_code'],
        'revoked' => false,
    ]);
    $productClient->save();

    $this->actingAs($admin)->postJson("/mcp-oauth-clients/{$productClient->getKey()}/block")->assertNotFound();
    $this->actingAs($admin)->postJson('/mcp-oauth-clients/bulk-block', ['client_ids' => [(string) $productClient->getKey()]])->assertNoContent();

    expect(isClientRevoked($productClient))->toBeFalse()
        ->and($this->actingAs($admin)->getJson('/mcp-oauth-clients')->json('clients.data'))->toBe([]);
});

it('shows a client as ever authorised once approved, after its grant is purged (#39 review m1)', function (): void {
    registerAdminRoutes();
    $client = $this->createClient();
    OAuthClientMetadata::query()->where('client_id', $client->getKey())->update(['first_authorized_at' => now()->subDays(100)]);

    $listedClient = collect($this->actingAs(adminUser($this))->getJson('/mcp-oauth-clients')->assertOk()->json('clients.data'))
        ->firstWhere('id', (string) $client->getKey());

    expect($listedClient['hasEverAuthorized'])->toBeTrue();
});

it('needs a signed-in user before any permission (#39 review m2)', function (): void {
    registerAdminRoutes();

    $this->getJson('/mcp-oauth-clients')->assertUnauthorized();
    $this->postJson('/mcp-oauth-clients/blocked-hosts', ['host' => 'evil.example'])->assertUnauthorized();
});

it('blocks a host without one transaction around the client walk (S39)', function (): void {
    config()->set('mcp-oauth.host_block_chunk_size', 2);
    array_map(fn (): Client => $this->createClient(['https://app.example/callback']), range(1, 3));
    $this->createClient(['https://other.example/callback']);
    $baseLevel = DB::transactionLevel();
    $openedLevels = [];
    Event::listen(TransactionBeginning::class, static function (TransactionBeginning $event) use (&$openedLevels, $baseLevel): void {
        $openedLevels[] = $event->connection->transactionLevel() - $baseLevel;
    });

    app(BlockRedirectHostAction::class)->execute('app.example', null, isSubdomainMatched: true);

    // One short transaction for the block row and its audit entry (firstOrCreate
    // may add a savepoint inside it), then one per blocked client, never nested.
    expect(array_slice($openedLevels, -3))->toBe([1, 1, 1])
        ->and(array_filter($openedLevels, static fn (int $level): bool => $level === 1))->toHaveCount(4);
});

/**
 * The grant store, observed: whether any of the client's Passport rows was already written when
 * the package asked the store to revoke the client's grants.
 */
final class PassportStateRecordingGrantStore implements GrantStoreContract
{
    /** @var list<bool> */
    public array $passportWrittenBeforeRevocation = [];

    public function __construct(private readonly FakeGrantStore $inner) {}

    public function revokeAllForClient(string $clientId, ?string $actorIdentifier, RevocationReasonEnum $reason): void
    {
        $this->passportWrittenBeforeRevocation[] = (bool) Passport::client()->newQuery()->whereKey($clientId)->value('revoked')
            || DB::table('oauth_access_tokens')->where('client_id', $clientId)->where('revoked', true)->exists()
            || DB::table('oauth_auth_codes')->where('client_id', $clientId)->where('revoked', true)->exists();
        $this->inner->revokeAllForClient($clientId, $actorIdentifier, $reason);
    }

    public function find(string $grantId): ?GrantRecordData
    {
        return $this->inner->find($grantId);
    }

    public function replace(ConsentDecisionData $decision): GrantRecordData
    {
        return $this->inner->replace($decision);
    }

    public function revoke(string $grantId, ?string $actorIdentifier, RevocationReasonEnum $reason): bool
    {
        return $this->inner->revoke($grantId, $actorIdentifier, $reason);
    }

    public function purgeRevokedBefore(DateTimeImmutable $cutoff): int
    {
        return $this->inner->purgeRevokedBefore($cutoff);
    }

    public function everAuthorized(array $clientIds): array
    {
        return $this->inner->everAuthorized($clientIds);
    }

    public function activeForUser(Authenticatable $user): array
    {
        return $this->inner->activeForUser($user);
    }

    public function bindingKey(GrantRecordData $grant): string|int
    {
        return $this->inner->bindingKey($grant);
    }
}

it('revokes the product\'s grants before it writes any Passport row of the client', function (string $action): void {
    ['client' => $client] = clientWithCredentials($this);
    $clientId = (string) $client->getKey();
    $recorder = new PassportStateRecordingGrantStore($this->grantStore());
    $this->app->instance(GrantStoreContract::class, $recorder);

    match ($action) {
        'block' => app(BlockClientAction::class)->execute($client, null),
        'organisation reassignment' => app(ReassignClientOrganisationAction::class)->execute($clientId, (string) Str::uuid7()),
        'CIMD sweep' => (function () use ($clientId): void {
            OAuthClientMetadata::query()->where('client_id', $clientId)->update(['registration_source' => 'cimd']);
            test()->artisan('mcp-oauth:revoke-cimd-clients')->assertSuccessful();
        })(),
        // The refetch and Companion paths share this method under the metadata lock.
        'CIMD refetch' => DB::transaction(static fn () => app(RevokeCimdClientsAction::class)->revokeLockedClient($clientId, 'metadata_document_changed')),
    };

    expect($recorder->passportWrittenBeforeRevocation)->toBe([false])
        ->and(areClientCredentialsRevoked($client))->toBeTrue();
})->with(['block', 'organisation reassignment', 'CIMD sweep', 'CIMD refetch']);

it('renews a host block once its expiry is reached', function (int $offsetSeconds): void {
    $this->freezeSecond();
    $action = app(BlockRedirectHostAction::class);
    $block = $action->execute('expired.example', null, false);
    $block->update(['expires_at' => now()->addSeconds($offsetSeconds), 'metadata' => ['legacy' => 'previous block']]);

    $renewed = $action->execute('expired.example', null, true, 'Renewed');

    expect($renewed->getKey())->toBe($block->getKey())
        ->and($renewed->getAttribute('expires_at'))->toBeNull()
        ->and($renewed->getAttribute('reason'))->toBe('Renewed')
        ->and($renewed->getAttribute('metadata'))->toBeNull()
        ->and(app(RedirectUriGuard::class)->isHostBlocked('sub.expired.example'))->toBeTrue();
})->with(['expired earlier' => -60, 'expiry boundary' => 0]);

it('preserves the policy and evidence of an active host block', function (?int $expirySeconds): void {
    $action = app(BlockRedirectHostAction::class);
    $block = $action->execute('active.example', null, false, 'Original block');
    $block->update([
        'expires_at' => $expirySeconds === null ? null : now()->addSeconds($expirySeconds),
        'metadata' => ['case' => 'original'],
    ]);

    $repeated = $action->execute('active.example', null, true, 'Replacement');

    expect($repeated->getKey())->toBe($block->getKey())
        ->and($repeated->match_mode)->toBe(OAuthBlockedRedirectHost::MATCH_MODE_EXACT)
        ->and($repeated->getAttribute('reason'))->toBe('Original block')
        ->and($repeated->getAttribute('metadata'))->toBe(['case' => 'original']);
})->with(['permanent' => null, 'expires later' => 60]);
