<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Tests\Support;

use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\TestCase;
use Qiick\McpOAuth\Contracts\AdminSwitchContract;
use Qiick\McpOAuth\Contracts\ApiKeyAuthenticatorContract;
use Qiick\McpOAuth\Contracts\ConsentProviderContract;
use Qiick\McpOAuth\Contracts\ConsentViewContract;
use Qiick\McpOAuth\Contracts\GrantAuthorizerContract;
use Qiick\McpOAuth\Contracts\GrantCeilingContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Contracts\McpCredentialBinderContract;
use Qiick\McpOAuth\Internal\KeysetPages;
use Qiick\McpOAuth\Laravel\McpOAuthServiceProvider;
use Qiick\McpOAuth\Testing\FakeAdminSwitch;
use Qiick\McpOAuth\Testing\FakeApiKeyAuthenticator;
use Qiick\McpOAuth\Testing\FakeConsentProvider;
use Qiick\McpOAuth\Testing\FakeGrantAuthorizer;
use Qiick\McpOAuth\Testing\FakeGrantCeiling;
use Qiick\McpOAuth\Testing\FakeGrantStore;
use Qiick\McpOAuth\Testing\FakeMcpCredentialBinder;
use Qiick\McpOAuth\Views\InertiaConsentView;

/**
 * Boots a Testbench Laravel app with the package provider. CI runs the suite
 * on Laravel 12 and 13, and on SQLite / PostgreSQL / MySQL / MariaDB when
 * DB_CONNECTION is set.
 */
abstract class PackageTestCase extends TestCase
{
    /**
     * No test reaches the network or spawns a process through Laravel's
     * clients unfaked (fleet convention F25). The real-HTTP and race tests
     * drive `php -S` and helper scripts with Guzzle and Symfony Process
     * directly, on purpose.
     */
    protected function setUp(): void
    {
        parent::setUp();

        Http::preventStrayRequests();
        Process::preventStrayProcesses();
    }

    protected function tearDown(): void
    {
        $database = $this->app?->resolved('db') === true ? $this->app->make(DatabaseManager::class) : null;

        try {
            parent::tearDown();
        } finally {
            // A test that lowered the page size to cross page boundaries leaves no trace.
            KeysetPages::$rowsPerPage = KeysetPages::ROWS_PER_PAGE;

            // Testbench applications can keep one another alive through event
            // and reconnection closures until the cycle collector runs.
            foreach ($database?->getConnections() ?? [] as $connection) {
                $connection->disconnect();
            }
        }
    }

    /**
     * @param  Application  $app
     * @return list<class-string>
     */
    protected function getPackageProviders($app): array
    {
        return [McpOAuthServiceProvider::class];
    }

    /**
     * @param  Application  $app
     */
    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:'.base64_encode(random_bytes(32)));
        $app['config']->set('app.url', 'https://mcp-oauth.test');
        $timeZone = getenv('MCP_OAUTH_TEST_TIMEZONE') ?: 'UTC';
        $app['config']->set('app.timezone', $timeZone);
        date_default_timezone_set($timeZone);
        // The Testbench schema only contains the package's tables.
        $app['config']->set('cache.default', 'array');
        $app['config']->set('session.driver', 'array');
        // Most tests exercise consent itself. Those about the browser binding turn it on.
        $app['config']->set('mcp-oauth.bind_consent_to_browser', false);
        // mcp_enabled stays null: missing product adapters must not fail boot.
        // Passport gives a client without a provider this guard's provider, and
        // export and erasure attribute credentials to it.
        $app['config']->set('auth.guards.api', ['driver' => 'passport', 'provider' => 'users']);
        $app->singleton(GrantCeilingContract::class, TestGrantCeiling::class);

        TestDatabaseConnection::configure($app['config'], ':memory:');
    }

    /** The product binds its admin setting; the package reads it on every request, so no reset is needed. */
    protected function bindAdminSwitch(bool $isEnabled = true): void
    {
        $this->app->instance(AdminSwitchContract::class, new FakeAdminSwitch($isEnabled));
    }

    /** Every adapter a wired product must bind, as fakes. */
    protected function bindEveryAdapter(): void
    {
        $this->app->instance(ConsentProviderContract::class, new FakeConsentProvider(AuthorizeFlowTestCase::defaultConsentOptions()));
        $this->app->bind(ConsentViewContract::class, InertiaConsentView::class);
        $this->app->singleton(GrantStoreContract::class, FakeGrantStore::class);
        $this->app->singleton(GrantCeilingContract::class, FakeGrantCeiling::class);
        $this->app->instance(GrantAuthorizerContract::class, new FakeGrantAuthorizer);
        $this->app->instance(ApiKeyAuthenticatorContract::class, new FakeApiKeyAuthenticator);
        $this->app->instance(McpCredentialBinderContract::class, new FakeMcpCredentialBinder);
    }

    /** The product declares its MCP flag: the package is wired (adapters required, Passport hardened). */
    protected function wireProduct(): void
    {
        config()->set('mcp-oauth.mcp_enabled', true);
    }

    /** The product has not declared its MCP flag yet: the package stays inert and OAuth off. */
    protected function unwireProduct(): void
    {
        config()->set('mcp-oauth.mcp_enabled', null);
    }

    protected function defineDatabaseMigrations(): void
    {
        // Persistent engines keep tables across Pest cases and runs; wipe before
        // each boot, Passport's too (the flow test cases create them again).
        foreach (['oauth_auth_codes', 'oauth_access_tokens', 'oauth_refresh_tokens', 'oauth_clients', 'oauth_device_codes'] as $passportTable) {
            Schema::dropIfExists($passportTable);
        }

        Schema::dropIfExists('oauth_consent_records');
        Schema::dropIfExists('oauth_signing_keys');
        Schema::dropIfExists('oauth_pending_revocations');
        Schema::dropIfExists('oauth_auth_code_exchanges');
        Schema::dropIfExists('oauth_blocked_redirect_hosts');
        Schema::dropIfExists('oauth_client_metadata');
        Schema::dropIfExists('oauth_grant_bindings');
        Schema::dropIfExists('resource_grants');
        Schema::dropIfExists('principals');
        Schema::dropIfExists('users');

        Schema::create('users', function (Blueprint $table): void {
            $table->id();
            $table->timestamp('email_verified_at')->nullable();
            $table->timestamps();
        });

        TestGrantCeiling::createSchema();
        $this->loadMigrationsFrom(__DIR__.'/../../database/migrations');
    }
}
