<?php

declare(strict_types=1);

use Illuminate\Console\Scheduling\Event as ScheduledEvent;
use Illuminate\Console\Scheduling\Schedule;
use Qiick\McpOAuth\Exceptions\InvalidMcpOAuthConfigException;
use Qiick\McpOAuth\Laravel\McpOAuthServiceProvider;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;

uses(AuthorizeFlowTestCase::class);

/**
 * The package schedules its own retention commands (fleet convention F9):
 * on one server, never overlapping, behind `mcp-oauth.retention.schedule`,
 * and only once the product sets mcp_enabled (F3: unset registers nothing).
 */

/**
 * @return array<string, ScheduledEvent> the package's scheduled commands by name
 */
function scheduledRetentionCommands(): array
{
    $scheduledCommands = [];

    foreach (app(Schedule::class)->events() as $scheduledEvent) {
        if (preg_match('/(mcp-oauth:[a-z-]+)/', (string) $scheduledEvent->command, $match) === 1) {
            $scheduledCommands[$match[1]] = $scheduledEvent;
        }
    }

    ksort($scheduledCommands);

    return $scheduledCommands;
}

it('schedules every retention command on one server, without overlapping', function (): void {
    $this->wireProduct();

    $scheduledCommands = scheduledRetentionCommands();

    expect(array_keys($scheduledCommands))->toBe(['mcp-oauth:complete-revocations', 'mcp-oauth:prune-auth-code-exchanges', 'mcp-oauth:prune-revoked', 'mcp-oauth:prune-unused-clients'])
        ->and($scheduledCommands['mcp-oauth:complete-revocations']->expression)->toBe('*/5 * * * *')
        ->and($scheduledCommands['mcp-oauth:prune-auth-code-exchanges']->expression)->toBe('0 0 * * *')
        ->and($scheduledCommands['mcp-oauth:prune-revoked']->expression)->toBe('0 0 * * *')
        ->and($scheduledCommands['mcp-oauth:prune-unused-clients']->expression)->toBe('0 * * * *');

    foreach ($scheduledCommands as $scheduledCommand) {
        expect($scheduledCommand->onOneServer)->toBeTrue()
            ->and($scheduledCommand->withoutOverlapping)->toBeTrue();
    }
});

it('schedules them from a config published before the retention key existed (F1)', function (): void {
    $this->wireProduct();
    $publishedConfig = config('mcp-oauth');
    unset($publishedConfig['retention']);
    config()->set('mcp-oauth', $publishedConfig);

    expect(scheduledRetentionCommands())->toHaveCount(4);
});

it('schedules nothing while the product has not set mcp_enabled (F3) or schedules them itself', function (bool $isProductWired, bool $shouldSchedule): void {
    $isProductWired ? $this->wireProduct() : $this->unwireProduct();
    config()->set('mcp-oauth.retention.schedule', $shouldSchedule);

    expect(scheduledRetentionCommands())->toBe([]);
})->with([
    'mcp_enabled unset' => [false, true],
    'schedule switched off' => [true, false],
]);

it('hands the raw switch to boot validation instead of casting it (F1)', function (): void {
    putenv('MCP_OAUTH_RETENTION_SCHEDULE=flase');
    $_ENV['MCP_OAUTH_RETENTION_SCHEDULE'] = 'flase';
    $_SERVER['MCP_OAUTH_RETENTION_SCHEDULE'] = 'flase';

    try {
        $packageConfig = require __DIR__.'/../../config/mcp-oauth.php';

        expect($packageConfig['retention']['schedule'])->toBe('flase');
    } finally {
        putenv('MCP_OAUTH_RETENTION_SCHEDULE');
        unset($_ENV['MCP_OAUTH_RETENTION_SCHEDULE'], $_SERVER['MCP_OAUTH_RETENTION_SCHEDULE']);
    }
});

it('refuses to boot with a retention switch that is not a boolean (F1)', function (mixed $invalidValue): void {
    config(['mcp-oauth.retention.schedule' => $invalidValue]);

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())
        ->toThrow(InvalidMcpOAuthConfigException::class, 'mcp-oauth config [retention.schedule] must be true or false.');
})->with(['flase', 'sometimes', '', 2, [[]]]);

it('boots with every spelling of the switch Laravel reads as a boolean', function (mixed $validValue, bool $shouldSchedule): void {
    $this->enableOAuth();
    config(['mcp-oauth.retention.schedule' => $validValue]);

    (new McpOAuthServiceProvider($this->app))->boot();

    expect(scheduledRetentionCommands())->toHaveCount($shouldSchedule ? 4 : 0);
})->with([
    'true' => [true, true],
    'false' => [false, false],
    '"on"' => ['on', true],
    '"off"' => ['off', false],
    '"1"' => ['1', true],
    '"0"' => ['0', false],
]);

it('checks that Passport purge retention covers the refresh lifetime', function (string $options, bool $isSafe, int $lifetimeDays = 30): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.refresh_token_ttl_days', $lifetimeDays);
    McpOAuthRoutes::register();
    app(Schedule::class)->command(trim('passport:purge '.$options))->daily();
    $minimumHours = $lifetimeDays * 24;
    $warning = "Schedule passport:purge --expired --hours={$minimumHours} or greater to preserve refresh-token reuse detection.";
    $check = $this->artisan('mcp-oauth:check');

    if ($isSafe) {
        $check->doesntExpectOutput($warning);
    } else {
        $check->expectsOutput($warning);
    }

    $check->assertSuccessful();
})->with([
    'bare purge' => ['', false],
    'default hours' => ['--expired', false],
    'short retention' => ['--expired --hours=719', false],
    'configured lifetime' => ['--expired --hours=720', false, 45],
    'exact lifetime' => ['--expired --hours=720', true],
    'quoted longer retention' => ['--expired --hours "721"', true],
    'revoked regardless of hours' => ['--expired --hours=720 --revoked', false],
]);
