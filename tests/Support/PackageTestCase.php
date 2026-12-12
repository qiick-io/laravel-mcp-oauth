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
use Qiick\McpOAuth\Contracts\GrantCeilingContract;
use Qiick\McpOAuth\Laravel\McpOAuthServiceProvider;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Testing\FakeAdminSwitch;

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
        // AdminSwitchContract stays unbound: missing product adapters must not fail boot.
        // Passport gives a client without a provider this guard's provider, and
        // export and erasure attribute credentials to it.
        $app['config']->set('auth.guards.api', ['driver' => 'passport', 'provider' => 'users']);
        $app->singleton(GrantCeilingContract::class, TestGrantCeiling::class);

        TestDatabaseConnection::configure($app['config'], ':memory:');
    }

    /** The product binds its admin setting: the package is wired and OAuth follows the setting. */
    protected function bindAdminSwitch(bool $isEnabled = true): void
    {
        $this->app->instance(AdminSwitchContract::class, new FakeAdminSwitch($isEnabled));
        $this->app->forgetInstance(McpOAuthServer::class);
    }

    /** The product has not bound AdminSwitchContract yet: the package stays inert. */
    protected function unbindAdminSwitch(): void
    {
        $this->app->offsetUnset(AdminSwitchContract::class);
        $this->app->forgetInstance(McpOAuthServer::class);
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
