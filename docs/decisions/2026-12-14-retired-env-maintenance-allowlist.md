# 2026-12-14: Retired environment switches allow build and upgrade commands

**Decided by:** the maintainer (Excubia adoption review finding F4).

**Context.** After `v1.0.0-rc.1`, loading `config/mcp-oauth.php` threw whenever
`MCP_OAUTH_ENABLED`, `MCP_OAUTH_CIMD_ENABLED` or
`MCP_OAUTH_MIGRATIONS_CLIENT_ORGANISATION_TRIGGER` was present at any value.
Composer's `post-autoload-dump` runs `php artisan package:discover`, so a
product deploy aborted before `<app>:upgrade` could carry a legacy opt-out into
Settings. Operators who deleted the variables to unblock install lost the
opt-out and OAuth came back on (default unbound = on).

**Decision.** Keep fail-closed for serving: HTTP, queue workers, the scheduler
and any command that issues or validates tokens still refuse. Allow-list build
and maintenance Artisan commands with a clear stderr warning, force
`mcp_enabled` to null while a retired switch remains, and expose
`RetiredEnvironmentGuard::allowCommands()` for product carry-over commands that
are not named `<app>:upgrade`.

**Alternatives rejected.**

- Document only: switch off in Settings on the previous build, then remove the
  variables before deploy. Correct but easy to miss under pressure; Composer
  still breaks when the variables are kept for the upgrade path.
- Product-only unsets before `RegisterProviders`: works for one app's allow-list
  and still failed for `package:discover` unless every product listed it.

**Consequences.** Additive and compatible with `v1.0.0-rc.1`. Products that
published an older `config/mcp-oauth.php` with a hard throw must replace that
block with `RetiredEnvironmentGuard::assertMayLoadConfiguration()` or delete
the published file. A warm `config:cache` still refuses ordinary boots because
the service provider calls `assertMayBoot()` even when the package config file
is not required.
