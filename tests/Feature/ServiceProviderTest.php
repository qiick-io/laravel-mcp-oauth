<?php

declare(strict_types=1);

use Illuminate\Auth\Events\Logout;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\File;
use Illuminate\Support\ServiceProvider;
use Illuminate\Support\Str;
use Laravel\Passport\Bridge\AccessTokenRepository;
use Qiick\McpOAuth\ClientMetadataUriGuard;
use Qiick\McpOAuth\Contracts\ClientMetadataDocumentFetcherContract;
use Qiick\McpOAuth\Exceptions\InvalidMcpOAuthConfigException;
use Qiick\McpOAuth\Internal\BlockedHostCatalog;
use Qiick\McpOAuth\Internal\OutboundClientMetadataDocumentFetcher;
use Qiick\McpOAuth\Laravel\McpOAuthServiceProvider;
use Qiick\McpOAuth\McpOAuthReadiness;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\RedirectUriGuard;
use Qiick\McpOAuth\Testing\FakeAdminSwitch;

it('merges the package defaults into the mcp-oauth config', function (): void {
    // No deployment switch: OAuth follows the product admin setting alone; the
    // removed one is read only so a leftover off fails safe.
    expect(config('mcp-oauth.enabled'))->toBeNull();
    expect(config('mcp-oauth.mcp_enabled'))->toBeNull();
    expect(config('mcp-oauth.mcp_path'))->toBe('mcp');
    expect(config('mcp-oauth.access_token_ttl_minutes'))->toBe('60');
    expect(config('mcp-oauth.refresh_token_ttl_days'))->toBe('30');
    expect(config('mcp-oauth.auth_code_ttl_minutes'))->toBe('10');
    expect(config('mcp-oauth.registrations_per_minute'))->toBe('10');
    expect(config('mcp-oauth.authorize_requests_per_minute'))->toBe('30');
    expect(config('mcp-oauth.authorize_requests_per_client_per_minute'))->toBe('20');
    expect(config('mcp-oauth.token_requests_per_minute'))->toBe('60');
    expect(config('mcp-oauth.token_requests_per_client_per_minute'))->toBe('30');
    expect(config('mcp-oauth.revoke_requests_per_minute'))->toBe('30');
    expect(config('mcp-oauth.revoke_requests_per_client_per_minute'))->toBe('20');
    expect(config('mcp-oauth.registrations_global_cap'))->toBe('10000');
    expect(config('mcp-oauth.unused_client_retention_hours'))->toBe('24');
    expect(config('mcp-oauth.revoked_retention_days'))->toBe('90');
    expect(config('mcp-oauth.spec_revision'))->toBe('2026-07-28');
    expect(config('mcp-oauth.cimd.consent_displays_metadata_document_host'))->toBeFalse();
    expect(config('mcp-oauth.cimd.max_document_bytes'))->toBe('65536');
    expect(config('mcp-oauth.mcp_auth_failures_per_minute'))->toBe('20');
    expect(config('mcp-oauth.host_block_chunk_size'))->toBe(100);
    expect(config('mcp-oauth.grant_binding_column'))->toBe('grant_binding_id');
    expect(config('mcp-oauth.user_model'))->toBeNull();
    expect(config('mcp-oauth.migrations.load'))->toBeTrue();
});

it('provides the isolated Outbound fetcher while leaving CIMD off until the product is ready', function (): void {
    expect(app(ClientMetadataDocumentFetcherContract::class))->toBeInstanceOf(OutboundClientMetadataDocumentFetcher::class)
        ->and(app(McpOAuthServer::class)->supportsClientIdMetadataDocuments())->toBeFalse();
});

it('refuses to boot with an invalid CIMD consent declaration', function (): void {
    config()->set('mcp-oauth.cimd.consent_displays_metadata_document_host', 'invalid');

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())
        ->toThrow(InvalidMcpOAuthConfigException::class, 'cimd.consent_displays_metadata_document_host');
});

it('lets an app publish the config file', function (): void {
    // The mapping, not a real publish: writing into Testbench's shared
    // skeleton raced with parallel workers loading their config from it.
    $publishedFiles = ServiceProvider::pathsToPublish(McpOAuthServiceProvider::class, 'mcp-oauth-config');

    expect(array_values($publishedFiles))->toBe([config_path('mcp-oauth.php')])
        ->and(realpath((string) array_key_first($publishedFiles)))->toBe(realpath(__DIR__.'/../../config/mcp-oauth.php'));
});

it('lets an app publish all create migrations under mcp-oauth-migrations', function (): void {
    $previousDatabasePath = database_path();
    $databasePath = sys_get_temp_dir().'/mcp-oauth-publish-'.Str::random(12);
    $this->app->useDatabasePath($databasePath);

    try {
        (new McpOAuthServiceProvider($this->app))->boot();
        $this->artisan('vendor:publish', ['--tag' => 'mcp-oauth-migrations'])->assertSuccessful();

        $published = File::files(database_path('migrations'));
        $migrationNames = array_map(static fn (SplFileInfo $migration): string => substr($migration->getFilename(), 18), $published);

        expect($migrationNames)->toEqualCanonicalizing([
            'create_oauth_auth_code_exchanges_table.php',
            'create_oauth_blocked_redirect_hosts_table.php',
            'create_oauth_client_metadata_table.php',
            'create_oauth_consent_records_table.php',
            'create_oauth_grant_bindings_table.php',
            'create_oauth_signing_keys_table.php',
            'create_oauth_pending_revocations_table.php',
            'add_bookkeeping_to_oauth_signing_keys_table.php',
            'add_schema_version_to_oauth_pending_revocations_table.php',
            'add_client_id_indexes_to_passport_token_tables.php',
        ]);
    } finally {
        $this->app->useDatabasePath($previousDatabasePath);
        File::deleteDirectory($databasePath);
    }
});

it('publishes both Passport binding variants outside the migration directory', function (): void {
    $publishedFiles = ServiceProvider::pathsToPublish(McpOAuthServiceProvider::class, 'mcp-oauth-binding-stub');

    expect(array_values($publishedFiles))->toBe([
        database_path('stubs/mcp-oauth/passport-token-binding-bigint.php.stub'),
        database_path('stubs/mcp-oauth/passport-token-binding-uuid.php.stub'),
    ]);

    foreach (array_keys($publishedFiles) as $stub) {
        expect($stub)->toBeFile();
    }
});

it('pins laravel/mcp\'s authorization server to the issuer, unless the product set one (S13)', function (?string $configured, string $expected): void {
    config()->set('app.url', 'https://mcp-oauth.test/');
    config()->set('mcp.authorization_server', $configured);

    (new McpOAuthServiceProvider($this->app))->boot();

    // Mcp::oauthRoutes() would otherwise fall back to url('/'), the request Host.
    expect(config('mcp.authorization_server'))->toBe($expected);
})->with([
    'unset' => [null, 'https://mcp-oauth.test'],
    'set by the product' => ['https://auth.example', 'https://auth.example'],
]);

it('reads the migration switch from MCP_OAUTH_MIGRATIONS_LOAD and refuses the pre-1.0 name', function (): void {
    $configFile = dirname(__DIR__, 2).'/config/mcp-oauth.php';
    $loadConfig = static fn (): array => require $configFile;

    try {
        putenv('MCP_OAUTH_MIGRATIONS_LOAD=false');
        expect($loadConfig()['migrations']['load'])->toBeFalse();

        foreach (['false', 'null', '(null)', ''] as $legacyValue) {
            putenv("MCP_OAUTH_LOAD_MIGRATIONS={$legacyValue}");
            expect($loadConfig)->toThrow(InvalidArgumentException::class, 'MCP_OAUTH_LOAD_MIGRATIONS was renamed MCP_OAUTH_MIGRATIONS_LOAD');
        }
    } finally {
        putenv('MCP_OAUTH_MIGRATIONS_LOAD');
        putenv('MCP_OAUTH_LOAD_MIGRATIONS');
    }
});

it('refuses to load config while a retired environment switch is present', function (string $switch, string $replacement): void {
    $configFile = dirname(__DIR__, 2).'/config/mcp-oauth.php';
    $previousArgv = $_SERVER['argv'] ?? [];
    // An ordinary command must stay fail-closed; maintenance allow-list is covered separately.
    $_SERVER['argv'] = ['artisan', 'mcp-oauth:check'];
    $loadConfig = static fn (): array => require $configFile;

    try {
        foreach (['true', 'false', '(null)', ''] as $value) {
            putenv("{$switch}={$value}");
            expect($loadConfig)->toThrow(InvalidArgumentException::class, "{$switch} was removed. {$replacement}");
        }
    } finally {
        putenv($switch);
        $_SERVER['argv'] = $previousArgv;
    }
})->with([
    ['MCP_OAUTH_ENABLED', 'Use the product OAuth admin setting'],
    ['MCP_OAUTH_CIMD_ENABLED', 'Use the product CIMD admin setting'],
    ['MCP_OAUTH_MIGRATIONS_CLIENT_ORGANISATION_TRIGGER', 'Set mcp-oauth.migrations.client_organisation_trigger in the product config'],
]);

it('keeps the host access token repository when the OAuth deployment gate is off', function (): void {
    $hostRepository = Mockery::mock(AccessTokenRepository::class);
    app()->bind(AccessTokenRepository::class, static fn (): AccessTokenRepository => $hostRepository);

    expect(app(AccessTokenRepository::class))->toBe($hostRepository);
});

it('publishes each token binding stub to its own file', function (): void {
    $publishedFiles = ServiceProvider::pathsToPublish(McpOAuthServiceProvider::class, 'mcp-oauth-binding-stub');

    expect($publishedFiles)->toHaveCount(2);

    foreach ($publishedFiles as $stub => $target) {
        expect($stub)->toBeFile()
            ->and(basename($stub))->toBe(basename($target));
    }
});

it('shares one instance of each URI guard and of the readiness check', function (string $service): void {
    expect(app($service))->toBe(app($service));
})->with([BlockedHostCatalog::class, RedirectUriGuard::class, ClientMetadataUriGuard::class, McpOAuthReadiness::class]);

it('refuses a resource path with a dot segment at boot', function (string $path): void {
    config()->set('mcp-oauth.mcp_path', $path);

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())
        ->toThrow(InvalidMcpOAuthConfigException::class, 'must not contain dot segments');
})->with(['mcp/./v1', 'mcp/../v1', 'mcp/%2e/v1']);

it('ignores a logout without a user or without a session', function (bool $hasSession): void {
    $request = Request::create('/logout');

    if ($hasSession) {
        $request->setLaravelSession(app('session.store'));
        $request->session()->put('authToken', 'pending-page');
    }

    $this->app->instance('request', $request);
    event(new Logout('web', null));
})->with(['without a user' => true, 'without a session' => false])->throwsNoExceptions();

it('fakes an admin switch that is off unless a test turns it on', function (): void {
    expect((new FakeAdminSwitch)->isEnabled())->toBeFalse()
        ->and((new FakeAdminSwitch(true))->isEnabled())->toBeTrue();
});
