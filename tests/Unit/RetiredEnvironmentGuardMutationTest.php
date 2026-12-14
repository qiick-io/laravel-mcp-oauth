<?php

declare(strict_types=1);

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
});

it('freezes the retired switches and maintenance allow-list', function (): void {
    expect(RetiredEnvironmentGuard::retiredSwitches())->toBe([
        'MCP_OAUTH_ENABLED' => 'Use the product OAuth admin setting.',
        'MCP_OAUTH_CIMD_ENABLED' => 'Use the product CIMD admin setting.',
        'MCP_OAUTH_MIGRATIONS_CLIENT_ORGANISATION_TRIGGER' => 'Set mcp-oauth.migrations.client_organisation_trigger in the product config.',
    ])
        ->and(array_keys(RetiredEnvironmentGuard::retiredSwitches()))->toHaveCount(3)
        ->and(RetiredEnvironmentGuard::maintenanceCommands())->toBe([
            'package:discover',
            'config:clear',
            'config:cache',
            'config:show',
            'optimize',
            'optimize:clear',
            'view:cache',
            'view:clear',
            'route:cache',
            'route:clear',
            'event:cache',
            'event:clear',
            'migrate:status',
            'about',
            'list',
            'clear-compiled',
        ])
        ->and(RetiredEnvironmentGuard::maintenanceCommands())->toHaveCount(16);
});

it('lists every present retired switch and refuses when the process is not maintenance', function (): void {
    $previousArgv = $_SERVER['argv'] ?? [];
    $_SERVER['argv'] = ['artisan', 'mcp-oauth:check'];

    try {
        expect(RetiredEnvironmentGuard::presentVariables())->toBe([]);

        foreach (RetiredEnvironmentGuard::retiredSwitches() as $variable => $replacement) {
            putenv("{$variable}=false");
            $_ENV[$variable] = 'false';

            expect(RetiredEnvironmentGuard::presentVariables())->toContain($variable)
                ->and(fn () => RetiredEnvironmentGuard::assertMayLoadConfiguration())
                ->toThrow(InvalidArgumentException::class, "{$variable} was removed. {$replacement}");

            putenv($variable);
            unset($_ENV[$variable], $_SERVER[$variable]);
        }
    } finally {
        $_SERVER['argv'] = $previousArgv;
    }
});

it('allows every built-in maintenance command and every :upgrade name', function (string $command): void {
    $previousArgv = $_SERVER['argv'] ?? [];
    $_SERVER['argv'] = ['artisan', $command];
    putenv('MCP_OAUTH_ENABLED=false');
    $_ENV['MCP_OAUTH_ENABLED'] = 'false';
    $_SERVER['__MCP_OAUTH_RETIRED_ENV_WARNED'] = true;

    try {
        expect(RetiredEnvironmentGuard::isAllowedMaintenanceProcess())->toBeTrue();
        expect(fn () => RetiredEnvironmentGuard::assertMayBoot($this->app['config']))->not->toThrow(InvalidArgumentException::class);
    } finally {
        $_SERVER['argv'] = $previousArgv;
        putenv('MCP_OAUTH_ENABLED');
        unset($_ENV['MCP_OAUTH_ENABLED'], $_SERVER['MCP_OAUTH_ENABLED']);
    }
})->with([
    ...RetiredEnvironmentGuard::maintenanceCommands(),
    'excubia:upgrade',
    'instituta:upgrade',
]);

it('parses artisan argv around options, empty tokens and the end-of-options marker', function (array $argv, bool $isAllowed): void {
    $previousArgv = $_SERVER['argv'] ?? [];
    $_SERVER['argv'] = $argv;

    try {
        expect(RetiredEnvironmentGuard::isAllowedMaintenanceProcess())->toBe($isAllowed);
    } finally {
        $_SERVER['argv'] = $previousArgv;
    }
})->with([
    'bare artisan' => [['artisan'], false],
    'empty token then discover' => [['artisan', '', 'package:discover'], true],
    'env equals form' => [['artisan', '--env=testing', 'package:discover'], true],
    'env value form' => [['artisan', '--env', 'testing', 'config:clear'], true],
    'short env' => [['artisan', '-e', 'testing', 'optimize:clear'], true],
    'other flag then discover' => [['artisan', '--verbose', 'package:discover'], true],
    'end of options' => [['artisan', '--', 'package:discover'], true],
    'end of options without command' => [['artisan', '--'], false],
    'end of options empty command' => [['artisan', '--', ''], false],
    'end of options empty then discover' => [['artisan', '--', '', 'package:discover'], false],
    'end of options non-string' => [['artisan', '--', 12], false],
    'end of options non-string then discover' => [['artisan', '--', 12, 'package:discover'], false],
    'non-string token then discover' => [['artisan', 12, 'package:discover'], true],
    'queue stays refused' => [['artisan', 'queue:work'], false],
    'env alone is not a command' => [['artisan', '--env', 'testing'], false],
]);

it('consults command arguments only on CLI SAPIs', function (string $sapi, bool $isAllowed): void {
    $previousArgv = $_SERVER['argv'] ?? [];
    $_SERVER['argv'] = ['artisan', 'package:discover'];

    try {
        expect(RetiredEnvironmentGuard::isAllowedMaintenanceProcess($sapi))->toBe($isAllowed);
    } finally {
        $_SERVER['argv'] = $previousArgv;
    }
})->with([
    'CLI' => ['cli', true],
    'PHP debugger' => ['phpdbg', true],
    'built-in web server' => ['cli-server', false],
    'FastCGI' => ['fpm-fcgi', false],
]);

it('refuses when argv is missing or not a list of tokens', function (): void {
    $previousArgv = $_SERVER['argv'] ?? null;

    try {
        unset($_SERVER['argv']);
        expect(RetiredEnvironmentGuard::isAllowedMaintenanceProcess())->toBeFalse();

        $_SERVER['argv'] = 'artisan';
        expect(RetiredEnvironmentGuard::isAllowedMaintenanceProcess())->toBeFalse();
    } finally {
        if ($previousArgv === null) {
            unset($_SERVER['argv']);
        } else {
            $_SERVER['argv'] = $previousArgv;
        }
    }
});

it('merges allowCommands without empty names or duplicates and refuses unknown commands', function (): void {
    $previousArgv = $_SERVER['argv'] ?? [];
    putenv('MCP_OAUTH_CIMD_ENABLED=off');
    $_ENV['MCP_OAUTH_CIMD_ENABLED'] = 'off';

    try {
        RetiredEnvironmentGuard::allowCommands('', 'first-command', 'first-command', 'second-command');
        expect($_SERVER['__MCP_OAUTH_RETIRED_ENV_ALLOWED_COMMANDS'])->toBe(['first-command', 'second-command']);

        $_SERVER['argv'] = ['artisan', 'first-command'];
        expect(RetiredEnvironmentGuard::isAllowedMaintenanceProcess())->toBeTrue();

        $_SERVER['__MCP_OAUTH_RETIRED_ENV_ALLOWED_COMMANDS'] = ['keep', 12, 'after-int', '', 'after-empty'];
        RetiredEnvironmentGuard::allowCommands();
        expect($_SERVER['__MCP_OAUTH_RETIRED_ENV_ALLOWED_COMMANDS'])->toBe(['keep', 'after-int', 'after-empty']);

        RetiredEnvironmentGuard::allowCommands('another-command');
        expect($_SERVER['__MCP_OAUTH_RETIRED_ENV_ALLOWED_COMMANDS'])->toBe(['keep', 'after-int', 'after-empty', 'another-command']);

        $_SERVER['argv'] = ['artisan', 'keep'];
        expect(RetiredEnvironmentGuard::isAllowedMaintenanceProcess())->toBeTrue();

        $_SERVER['argv'] = ['artisan', 'not-allow-listed'];
        expect(RetiredEnvironmentGuard::isAllowedMaintenanceProcess())->toBeFalse()
            ->and(fn () => RetiredEnvironmentGuard::assertMayLoadConfiguration())
            ->toThrow(InvalidArgumentException::class, 'MCP_OAUTH_CIMD_ENABLED was removed');
    } finally {
        $_SERVER['argv'] = $previousArgv;
        putenv('MCP_OAUTH_CIMD_ENABLED');
        unset($_ENV['MCP_OAUTH_CIMD_ENABLED'], $_SERVER['MCP_OAUTH_CIMD_ENABLED']);
    }
});

it('records the maintenance warning once so a second assert stays quiet', function (): void {
    $previousArgv = $_SERVER['argv'] ?? [];
    $_SERVER['argv'] = ['artisan', 'package:discover'];
    putenv('MCP_OAUTH_ENABLED=false');
    $_ENV['MCP_OAUTH_ENABLED'] = 'false';

    try {
        expect(array_key_exists('__MCP_OAUTH_RETIRED_ENV_WARNED', $_SERVER))->toBeFalse();

        RetiredEnvironmentGuard::assertMayLoadConfiguration();
        $warning = $_SERVER['__MCP_OAUTH_RETIRED_ENV_WARNED'] ?? null;
        expect($warning)->toBeString()
            ->and($warning)->toContain('MCP_OAUTH_ENABLED')
            ->and($warning)->toContain('allow-listed for build and upgrade');

        RetiredEnvironmentGuard::assertMayLoadConfiguration();
        expect($_SERVER['__MCP_OAUTH_RETIRED_ENV_WARNED'])->toBe($warning);
    } finally {
        $_SERVER['argv'] = $previousArgv;
        putenv('MCP_OAUTH_ENABLED');
        unset($_ENV['MCP_OAUTH_ENABLED'], $_SERVER['MCP_OAUTH_ENABLED']);
    }
});
