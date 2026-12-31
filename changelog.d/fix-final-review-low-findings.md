### Security

- **Database errors in erasure and export.** `McpOAuthEraser` and `McpOAuthExporter` now also hide a `DeadlockException` or any other `PDOException`, not only a `QueryException`, so a deadlock inside the caller's transaction no longer carries the user key in its message.
- **Refresh token rotation.** The token endpoint always rotates refresh tokens, even with `Passport::$revokeRefreshTokenAfterUse = false`, and `mcp-oauth:check` fails on that setting. See [UPGRADING](UPGRADING.md#refresh-token-rotation-is-always-on).
- **Signing key during `/mcp` authentication.** The request memo holds only the public verification keys, so a product adapter or error reporter that dumps the request no longer sees the private signing key. `ManagedSigningKeysData` hides the private key from `print_r()` and `var_dump()`.

### Fixed

- **Audience column check.** `mcp-oauth:check` and the admin switch fail when `oauth_access_tokens.audience` is missing, instead of the token endpoint answering 503 on every code exchange. See [UPGRADING](UPGRADING.md#mcp-oauthcheck-checks-the-audience-column).
