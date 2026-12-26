### Changed

- **README.** The client administration routes act on the whole instance, so the permission middleware you name for `McpOAuthAdminRoutes::register()` must be an instance-level one. `docs/public-api.md` lists the default port warning of `mcp-oauth:check`.
