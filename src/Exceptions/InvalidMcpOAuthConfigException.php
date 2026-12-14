<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Exceptions;

use InvalidArgumentException;

/**
 * Boot-time config is invalid. Fail closed: never coerce or fall back.
 *
 * @api
 */
final class InvalidMcpOAuthConfigException extends InvalidArgumentException
{
    public static function invalidSection(string $configKey): self
    {
        return new self("Config [{$configKey}] must be an array.");
    }

    public static function invalidInteger(string $configKey, int $maximum): self
    {
        return new self(
            "mcp-oauth config [{$configKey}] must be an integer between 1 and {$maximum} (inclusive).",
        );
    }

    public static function invalidBoolean(string $configKey): self
    {
        return new self("mcp-oauth config [{$configKey}] must be true or false.");
    }

    /** Keeps the configured value parameter for existing callers of this factory. */
    public static function outOfRange(string $configKey, int $configuredValue, int $maximum): self
    {
        return new self(
            "mcp-oauth config [{$configKey}] is outside the allowed range 1..{$maximum}.",
        );
    }

    /** Keeps the configured bounds as parameters for existing callers. */
    public static function cimdCacheBoundsReversed(int $cacheMinSeconds, int $cacheMaxSeconds): self
    {
        return new self(
            'mcp-oauth config [cimd.cache_min_seconds] must not exceed [cimd.cache_max_seconds].',
        );
    }

    public static function invalidSpecRevision(): self
    {
        return new self(
            'mcp-oauth config [spec_revision] must be an MCP spec revision date (YYYY-MM-DD).',
        );
    }

    public static function passportGuardNotStateful(): self
    {
        return new self(
            'mcp-oauth needs [passport.guard] to name a session (stateful) guard: consent signs the user in between authorize and approve.',
        );
    }

    /**
     * @param  list<string>  $routeNames
     */
    public static function laravelMcpOAuthRoutesMounted(array $routeNames): self
    {
        return new self(
            'mcp-oauth is enabled beside laravel/mcp\'s own OAuth routes ['.implode(', ', $routeNames).'], whose documents follow the request Host. Remove Mcp::oauthRoutes(): McpOAuthRoutes::register() serves them.',
        );
    }

    public static function invalidGrantBindingColumn(): self
    {
        return new self(
            'mcp-oauth config [grant_binding_column] must name the oauth_access_tokens column that holds GrantStoreContract::bindingKey().',
        );
    }

    /**
     * @param  class-string  $contract
     */
    public static function missingAdapter(string $contract, string $remedy): self
    {
        return new self(
            "mcp-oauth is enabled but [{$contract}] is not bound. {$remedy} Bind adapters in a service provider's register().",
        );
    }
}
