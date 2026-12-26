<?php

declare(strict_types=1);

use Illuminate\Support\Env;
use Qiick\McpOAuth\RetiredEnvironmentGuard;

/*
 * qiick/laravel-mcp-oauth configuration.
 *
 * Every integer key is validated at boot; an invalid value fails
 * closed with a message instead of being cast or replaced.
 *
 * Retired environment switches refuse ordinary boots (HTTP, queue,
 * scheduler, token-issuing commands). Build and maintenance Artisan
 * commands are allow-listed with a warning so Composer
 * post-autoload-dump and product upgrades can still run; OAuth stays
 * forced off until the variables are removed (see UPGRADING.md).
 */
RetiredEnvironmentGuard::assertMayLoadConfiguration();

return [

    /*
     * Product MCP flag. Config key string or closure bound by the
     * product. Must be set before OAuth can be switched on; null until then.
     */
    'mcp_enabled' => null,

    /*
     * Resource path appended to APP_URL for the protected-resource identifier.
     */
    'mcp_path' => 'mcp',

    /*
     * Token lifetimes. Kept as raw env strings (or missing → default string)
     * so BoundedPositiveInt can reject float / scientific / signed forms
     * before any (int) cast. Boot fails closed outside 1..MAX.
     *
     * access: 1..1440 minutes (default 60)
     * refresh: 1..365 days (default 30)
     * auth code: 1..10 minutes (default 10; Passport/league AuthCodeGrant)
     */
    'access_token_ttl_minutes' => env('MCP_OAUTH_ACCESS_TOKEN_TTL_MINUTES', '60'),

    'refresh_token_ttl_days' => env('MCP_OAUTH_REFRESH_TOKEN_TTL_DAYS', '30'),

    'auth_code_ttl_minutes' => env('MCP_OAUTH_AUTH_CODE_TTL_MINUTES', '10'),

    // First-party Companion clients remain reserved when disabled. No env switch: bind
    // CompanionSwitchContract to the product admin setting; this is the unbound default.
    'companion' => [
        'enabled' => false,
        // Absolute time since consent for this installation.
        'grant_max_age_days' => env('MCP_OAUTH_COMPANION_GRANT_MAX_AGE_DAYS', '180'),
    ],

    /*
     * OAuth route limits use the caller's address. A client-specific limit
     * only counts traffic from that address. DCR also has a daily limit.
     * Raw env strings are bounded at boot. 429 responses include Retry-After.
     */
    'registrations_per_minute' => env('MCP_OAUTH_REGISTRATIONS_PER_MINUTE', '10'),

    'registrations_per_day' => env('MCP_OAUTH_REGISTRATIONS_PER_DAY', '120'),

    'authorize_requests_per_minute' => env('MCP_OAUTH_AUTHORIZE_REQUESTS_PER_MINUTE', '30'),

    'authorize_requests_per_client_per_minute' => env('MCP_OAUTH_AUTHORIZE_REQUESTS_PER_CLIENT_PER_MINUTE', '20'),

    // Adds a browser-bound continuation before the product renders consent.
    // Its cookie is Secure: set false only for a plain-HTTP localhost issuer
    // whose browser drops Secure cookies there.
    'bind_consent_to_browser' => true,

    'token_requests_per_minute' => env('MCP_OAUTH_TOKEN_REQUESTS_PER_MINUTE', '60'),

    'token_requests_per_client_per_minute' => env('MCP_OAUTH_TOKEN_REQUESTS_PER_CLIENT_PER_MINUTE', '30'),

    'revoke_requests_per_minute' => env('MCP_OAUTH_REVOKE_REQUESTS_PER_MINUTE', '30'),

    'revoke_requests_per_client_per_minute' => env('MCP_OAUTH_REVOKE_REQUESTS_PER_CLIENT_PER_MINUTE', '20'),

    /*
     * RFC 7009 revocation at POST oauth/revoke, advertised as
     * `revocation_endpoint`. No env switch: bind RevocationSwitchContract to
     * the product admin setting; this is the unbound default. A boolean:
     * `true`, `1`, `on` or `yes` keeps both on. Invalid values fail boot.
     */
    'revocation_enabled' => true,

    /*
     * Integer keys below stay raw env strings like the TTLs: `(int) env()`
     * would turn `1e3` into 1000 and `abc` into 0 before boot validation
     * sees them. Boot fails closed outside 1..the documented maximum.
     */
    'registrations_global_cap' => env('MCP_OAUTH_REGISTRATIONS_GLOBAL_CAP', '10000'),

    'unused_client_retention_hours' => env('MCP_OAUTH_UNUSED_CLIENT_RETENTION_HOURS', '24'),

    /*
     * Days a revoked client or grant stays before mcp-oauth:prune-revoked.
     */
    'revoked_retention_days' => env('MCP_OAUTH_REVOKED_RETENTION_DAYS', '90'),

    /*
     * /mcp Bearer auth-failure limiter (the /mcp Bearer authentication). Raw env string;
     * boot validates 1..10000 like the other per-minute caps (no (int) cast).
     */
    'mcp_auth_failures_per_minute' => env('MCP_OAUTH_MCP_AUTH_FAILURES_PER_MINUTE', '20'),

    'host_block_chunk_size' => 100,

    /*
     * MCP authorization spec revision pinned for new registrations.
     */
    'spec_revision' => env('MCP_OAUTH_SPEC_REVISION', '2026-07-28'),

    /*
     * Products declare consent readiness after their page displays the
     * document host. The administrator's setting controls live discovery.
     */
    'cimd' => [
        'consent_displays_metadata_document_host' => false,
        'max_document_bytes' => env('MCP_OAUTH_CIMD_MAX_DOCUMENT_BYTES', '65536'),
        'timeout_seconds' => env('MCP_OAUTH_CIMD_TIMEOUT_SECONDS', '5'),
        'cache_min_seconds' => env('MCP_OAUTH_CIMD_CACHE_MIN_SECONDS', '60'),
        'cache_max_seconds' => env('MCP_OAUTH_CIMD_CACHE_MAX_SECONDS', '86400'),
    ],

    /*
     * Column on oauth_access_tokens holding GrantStoreContract::bindingKey().
     */
    'grant_binding_column' => 'grant_binding_id',

    /*
     * User model for created_by on blocked hosts. Null falls back to
     * config('auth.providers.users.model') at runtime.
     */
    'user_model' => null,

    /*
     * The Laravel user provider whose people export and erasure act on: a
     * Passport user key means a person only within one provider. Null takes
     * auth.guards.api.provider, the provider Passport gives a client without
     * one. Export and erasure refuse while the Passport clients do not make
     * that provider unambiguous; mcp-oauth:check says why.
     */
    'subject_provider' => env('MCP_OAUTH_SUBJECT_PROVIDER'),

    /*
     * The package schedules its retention commands itself (fleet convention
     * F9), on one server and never overlapping, once mcp_enabled is set:
     * complete-revocations every five minutes, prune-unused-clients hourly,
     * and prune-revoked and prune-auth-code-exchanges daily.
     * Set false to schedule them differently in the product.
     */
    'retention' => [
        // Raw value: boot refuses anything that is not a boolean (F1), so a
        // typo never switches the purges on by being cast to true.
        'schedule' => env('MCP_OAUTH_RETENTION_SCHEDULE', true),
    ],

    /*
     * When true (default), the provider loads the core side table migrations.
     * Set false when the app publishes and owns the migration files.
     */
    'migrations' => [
        // The pre-1.0 name is refused, not aliased: a stale `false` under the
        // old name would otherwise turn loading back on without a word. Read
        // raw, before env() turns `null` or `(null)` into PHP null.
        'load' => Env::getRepository()->get('MCP_OAUTH_LOAD_MIGRATIONS') === null
            ? env('MCP_OAUTH_MIGRATIONS_LOAD', true)
            : throw new InvalidArgumentException('MCP_OAUTH_LOAD_MIGRATIONS was renamed MCP_OAUTH_MIGRATIONS_LOAD: rename it in .env (UPGRADING.md).'),
        'client_organisation_trigger' => true,
    ],

];
