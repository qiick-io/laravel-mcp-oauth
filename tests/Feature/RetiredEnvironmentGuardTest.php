<?php

declare(strict_types=1);

use Qiick\McpOAuth\Laravel\McpOAuthServiceProvider;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\RetiredEnvironmentGuard;

beforeEach(function (): void {
    foreach (array_keys(RetiredEnvironmentGuard::retiredSwitches()) as $variable) {
        putenv($variable);
        unset($_ENV[$variable], $_SERVER[$variable]);
    }

    unset(
        $_SERVER['__MCP_OAUTH_RETIRED_ENV_ALLOWED_COMMANDS'],
        $_SERVER['__MCP_OAUTH_RETIRED_ENV_WARNED'],
    );
});

afterEach(function (): void {
    foreach (array_keys(RetiredEnvironmentGuard::retiredSwitches()) as $variable) {
        putenv($variable);
        unset($_ENV[$variable], $_SERVER[$variable]);
    }

    unset(
        $_SERVER['__MCP_OAUTH_RETIRED_ENV_ALLOWED_COMMANDS'],
        $_SERVER['__MCP_OAUTH_RETIRED_ENV_WARNED'],
    );

    $_SERVER['argv'] = $_SERVER['argv'] ?? [];
});

it('loads config during package:discover while a retired switch is set and keeps OAuth forced off', function (string $switch): void {
    $previousArgv = $_SERVER['argv'] ?? [];
    $_SERVER['argv'] = ['artisan', 'package:discover'];
    putenv("{$switch}=false");
    $_ENV[$switch] = 'false';
    // Unit tests cover the warning; keep Feature stderr quiet.
    $_SERVER['__MCP_OAUTH_RETIRED_ENV_WARNED'] = true;

    try {
        $config = require dirname(__DIR__, 2).'/config/mcp-oauth.php';

        expect($config)->toBeArray()
            ->and(RetiredEnvironmentGuard::isAllowedMaintenanceProcess())->toBeTrue();

        config()->set('mcp-oauth', $config);
        config()->set('mcp-oauth.mcp_enabled', true);

        $provider = new McpOAuthServiceProvider($this->app);
        $provider->register();
        $provider->boot();

        expect(config('mcp-oauth.mcp_enabled'))->toBeNull()
            ->and($this->app->make(McpOAuthServer::class)->hasProductMcpFlag())->toBeFalse()
            ->and($this->app->make(McpOAuthServer::class)->isConfiguredEnabled())->toBeFalse();
    } finally {
        $_SERVER['argv'] = $previousArgv;
        putenv($switch);
        unset($_ENV[$switch], $_SERVER[$switch]);
    }
})->with(array_keys(RetiredEnvironmentGuard::retiredSwitches()));

it('allows a product upgrade command and an allowCommands hook while refusing ordinary artisan', function (): void {
    $previousArgv = $_SERVER['argv'] ?? [];
    putenv('MCP_OAUTH_ENABLED=false');
    $_ENV['MCP_OAUTH_ENABLED'] = 'false';

    try {
        $_SERVER['__MCP_OAUTH_RETIRED_ENV_WARNED'] = true;
        $_SERVER['argv'] = ['artisan', '--env=testing', 'excubia:upgrade', '--force'];
        expect(RetiredEnvironmentGuard::isAllowedMaintenanceProcess())->toBeTrue();
        expect(fn () => RetiredEnvironmentGuard::assertMayLoadConfiguration())->not->toThrow(InvalidArgumentException::class);

        $_SERVER['argv'] = ['artisan', 'queue:work'];
        expect(RetiredEnvironmentGuard::isAllowedMaintenanceProcess())->toBeFalse();
        expect(fn () => RetiredEnvironmentGuard::assertMayBoot())
            ->toThrow(InvalidArgumentException::class, 'MCP_OAUTH_ENABLED was removed');

        RetiredEnvironmentGuard::allowCommands('my-app:carry-legacy-mcp');
        $_SERVER['argv'] = ['artisan', 'my-app:carry-legacy-mcp'];
        expect(RetiredEnvironmentGuard::isAllowedMaintenanceProcess())->toBeTrue();
        expect(fn () => RetiredEnvironmentGuard::assertMayLoadConfiguration())->not->toThrow(InvalidArgumentException::class);
    } finally {
        $_SERVER['argv'] = $previousArgv;
        putenv('MCP_OAUTH_ENABLED');
        unset($_ENV['MCP_OAUTH_ENABLED'], $_SERVER['MCP_OAUTH_ENABLED']);
    }
});

it('refuses a non-maintenance boot while a retired switch is set', function (): void {
    $previousArgv = $_SERVER['argv'] ?? [];
    $_SERVER['argv'] = ['artisan', 'mcp-oauth:check'];
    putenv('MCP_OAUTH_CIMD_ENABLED=true');
    $_ENV['MCP_OAUTH_CIMD_ENABLED'] = 'true';

    try {
        expect(fn () => require dirname(__DIR__, 2).'/config/mcp-oauth.php')
            ->toThrow(InvalidArgumentException::class, 'MCP_OAUTH_CIMD_ENABLED was removed');
    } finally {
        $_SERVER['argv'] = $previousArgv;
        putenv('MCP_OAUTH_CIMD_ENABLED');
        unset($_ENV['MCP_OAUTH_CIMD_ENABLED'], $_SERVER['MCP_OAUTH_CIMD_ENABLED']);
    }
});
