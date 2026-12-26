### Changed

- Five methods that only the package calls are now `@internal` and outside the public API for `1.0.0`: `McpOAuthRoutes::servingProblems()`, `laravelMcpOAuthRouteNames()` and `foreignPassportRouteNames()`, and `RetiredEnvironmentGuard::retiredSwitches()` and `presentVariables()`. `mcp-oauth:check` reports what they return.
