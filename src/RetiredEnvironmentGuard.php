<?php

declare(strict_types=1);

namespace Qiick\McpOAuth;

use Illuminate\Support\Env;
use InvalidArgumentException;

/**
 * Refuses ordinary boots while a retired MCP OAuth environment switch is set,
 * and allows build / maintenance Artisan commands with a warning so Composer
 * `post-autoload-dump` (`package:discover`) and product upgrades can still run.
 * OAuth stays forced off while any retired switch remains: the variables must
 * never silently re-enable OAuth after an operator deletes them mid-deploy.
 *
 * Products register extra allow-listed commands (when the name is not
 * `<app>:upgrade`) from `Application::beforeBootstrapping(RegisterProviders::class, …)`
 * before providers load package config:
 *
 * `RetiredEnvironmentGuard::allowCommands('my-app:carry-legacy-mcp');`
 *
 * @api
 */
final class RetiredEnvironmentGuard
{
    private const string EXTRA_COMMANDS_SERVER_KEY = '__MCP_OAUTH_RETIRED_ENV_ALLOWED_COMMANDS';

    private const string WARNED_SERVER_KEY = '__MCP_OAUTH_RETIRED_ENV_WARNED';

    /**
     * Allow additional Artisan commands while retired switches remain set.
     * Call from `beforeBootstrapping(RegisterProviders::class)` before the
     * package config loads. Fleet `<app>:upgrade` commands are already allowed.
     */
    public static function allowCommands(string ...$commands): void
    {
        $allowed = self::extraAllowedCommands();

        foreach ($commands as $command) {
            if ($command === '') {
                continue;
            }

            if (in_array($command, $allowed, true)) {
                continue;
            }

            $allowed[] = $command;
        }

        $_SERVER[self::EXTRA_COMMANDS_SERVER_KEY] = $allowed;
    }

    /**
     * Retired environment switches and the guidance in the refusal message.
     * Returned from a method so PCOV covers each entry (class-const array
     * initializers are invisible to coverage and leave RemoveArrayItem uncovered).
     *
     * @return array<string, string>
     */
    public static function retiredSwitches(): array
    {
        return [
            'MCP_OAUTH_ENABLED' => 'Use the product OAuth admin setting.',
            'MCP_OAUTH_CIMD_ENABLED' => 'Use the product CIMD admin setting.',
            'MCP_OAUTH_MIGRATIONS_CLIENT_ORGANISATION_TRIGGER' => 'Set mcp-oauth.migrations.client_organisation_trigger in the product config.',
        ];
    }

    /**
     * Artisan commands that never issue or validate OAuth tokens.
     *
     * @return list<string>
     */
    public static function maintenanceCommands(): array
    {
        return [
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
        ];
    }

    /**
     * @return list<string>
     */
    public static function presentVariables(): array
    {
        $repository = Env::getRepository();
        $present = [];

        foreach (array_keys(self::retiredSwitches()) as $variable) {
            if ($repository->get($variable) !== null) {
                $present[] = $variable;
            }
        }

        return $present;
    }

    /**
     * Throws unless the current process is an allow-listed maintenance command.
     * Emits one warning when allowing.
     *
     * @throws InvalidArgumentException
     */
    public static function assertMayLoadConfiguration(): void
    {
        $present = self::presentVariables();

        if ($present === []) {
            return;
        }

        if (self::isAllowedMaintenanceProcess()) {
            self::warnOnce($present);

            return;
        }

        self::refuse($present);
    }

    /**
     * Same refuse / allow rule as config load, for boots that skip requiring
     * the package config file (a warm configuration cache).
     *
     * @throws InvalidArgumentException
     */
    public static function assertMayBoot(): void
    {
        self::assertMayLoadConfiguration();
    }

    public static function isAllowedMaintenanceProcess(): bool
    {
        $command = self::currentArtisanCommand();

        if ($command === null) {
            return false;
        }

        if (in_array($command, self::maintenanceCommands(), true)) {
            return true;
        }

        if (in_array($command, self::extraAllowedCommands(), true)) {
            return true;
        }

        // Fleet products name the upgrade `<app>:upgrade` (F18 / F35).
        return str_ends_with($command, ':upgrade');
    }

    /**
     * @return list<string>
     */
    private static function extraAllowedCommands(): array
    {
        $stored = $_SERVER[self::EXTRA_COMMANDS_SERVER_KEY] ?? null;

        if (! is_array($stored)) {
            return [];
        }

        $commands = [];

        foreach ($stored as $command) {
            if (! is_string($command) || $command === '') {
                continue;
            }

            $commands[] = $command;
        }

        return $commands;
    }

    private static function currentArtisanCommand(): ?string
    {
        // HTTP / Octane leave argv unset; queue workers are CLI with a
        // non-allow-listed command and are refused below.
        $arguments = $_SERVER['argv'] ?? null;

        if (! is_array($arguments)) {
            return null;
        }

        // Mirror Symfony ArgvInput::getFirstArgument: first non-option token
        // after the script name.
        $tokens = array_slice($arguments, 1);

        for ($index = 0, $count = count($tokens); $index < $count; $index++) {
            $token = $tokens[$index];

            if (! is_string($token) || $token === '') {
                continue;
            }

            if ($token === '--') {
                $next = $tokens[$index + 1] ?? null;

                // An empty name after `--` must not fall through to a later token.
                // @pest-mutate-ignore: EmptyStringToNotEmpty — empty is never a valid Artisan command.
                if (! is_string($next) || $next === '') {
                    return null;
                }

                // @pest-mutate-ignore: RemoveEarlyReturn — fall-through still resolves the same next token.
                return $next;
            }

            if (str_starts_with($token, '-')) {
                if (! str_contains($token, '=') && ($token === '--env' || $token === '-e')) {
                    $index++;
                }

                continue;
            }

            return $token;
        }

        return null;
    }

    /**
     * @param  list<string>  $present
     *
     * @throws InvalidArgumentException
     */
    private static function refuse(array $present): never
    {
        $variable = $present[0];
        $replacement = self::retiredSwitches()[$variable];

        throw new InvalidArgumentException("{$variable} was removed. {$replacement} Remove it from the environment (UPGRADING.md).");
    }

    /**
     * @param  list<string>  $present
     */
    private static function warnOnce(array $present): void
    {
        if (array_key_exists(self::WARNED_SERVER_KEY, $_SERVER)) {
            // @pest-mutate-ignore: RemoveEarlyReturn — a second call would only rewrite the same message.
            return;
        }

        $names = implode(', ', $present);
        $message = "[{$names}] was removed from MCP OAuth. Continuing because this Artisan command is allow-listed for build and upgrade; OAuth stays off until you remove the variable(s) (UPGRADING.md).\n";

        $_SERVER[self::WARNED_SERVER_KEY] = $message;
        // @pest-mutate-ignore: RemoveFunctionCall — STDERR is not captured in Pest; the message is asserted via the server key.
        fwrite(STDERR, $message);
    }
}
