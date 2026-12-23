## Qiick Laravel MCP OAuth

A Laravel authorization server for MCP and other registered resources, with OAuth discovery, access tokens and revocation. Once the RC is published, install with `composer require 'qiick/laravel-mcp-oauth:^1.0@rc' 'qiick/laravel-access:^1.0@rc' 'qiick/laravel-outbound:^1.0@rc'` and follow the README for dependency stability, published migrations and the host Passport token binding migration. Run `php artisan mcp-oauth:check` after migrating and binding product adapters.

- Register `Qiick\McpOAuth\McpOAuthRoutes::register()` from the product's MCP routes. Never mount `Mcp::oauthRoutes()` alongside it.
- Set the product MCP flag and bind `Qiick\McpOAuth\Contracts\AdminSwitchContract` to the product's admin setting. Use the canonical HTTPS origin from `APP_URL` for issuer and resource identifiers.
- Bind the product consent, grant persistence and authorizer contracts. Enforce the live grant perimeter for each operation and persist the approved resource-scope pairs unchanged.
- Authenticate against the exact registered resource and a server-selected operation. Preserve audience, wire-scope and current client ownership checks.
