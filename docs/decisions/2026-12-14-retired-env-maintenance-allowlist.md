# 2026-12-14: Retired environment switches allow build and upgrade commands

**Decided by:** the maintainer (Excubia adoption review finding F4).

**Context.** After `v1.0.0-rc.1`, loading `config/mcp-oauth.php` threw whenever
`MCP_OAUTH_ENABLED`, `MCP_OAUTH_CIMD_ENABLED` or
`MCP_OAUTH_MIGRATIONS_CLIENT_ORGANISATION_TRIGGER` was present at any value.
Composer's `post-autoload-dump` runs `php artisan package:discover`, so a
product deploy aborted before `<app>:upgrade` could carry a legacy opt-out into
Settings. Operators who deleted the variables to unblock install lost the
opt-out and OAuth came back on (default unbound = on).

**Decision.** Keep fail-closed for serving. HTTP, queue workers, the scheduler
and any command that issues or validates tokens still refuse. Apply the
allow-list only on the PHP CLI and PHP debugger. Warn on stderr, treat
`mcp_enabled` as unset at the point of use while a retired switch is recorded,
and expose
`RetiredEnvironmentGuard::allowCommands()` for product carry-over commands that
are not named `<app>:upgrade`.

**Alternatives rejected.**

- Switch off in Settings on the previous build, then remove the
  variables before deploy. Correct but easy to miss under pressure; Composer
  still breaks when the variables are kept for the upgrade path.
- Unset the variables in product code before `RegisterProviders`. Each product
  would have to cover its own upgrade commands and `package:discover`.

**Consequences.** Additive and compatible with `v1.0.0-rc.1`. Products that
published an older `config/mcp-oauth.php` with a hard throw must replace that
block with `RetiredEnvironmentGuard::assertMayLoadConfiguration()` or delete
the published file. The service provider records switch names in the config
cache because Laravel skips dotenv on cached boots. Serving stays blocked
until the variables are removed and the marked cache is cleared or rebuilt.

[PR #162](https://github.com/qiick-io/laravel-mcp-oauth/pull/162)
