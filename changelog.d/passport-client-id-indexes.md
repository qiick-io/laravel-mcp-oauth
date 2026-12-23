### Changed

- **Per-client lookups.** A new migration indexes `client_id` on Passport's
  `oauth_access_tokens` and `oauth_auth_codes`, so blocking, deleting or purging
  a client no longer scans them. `mcp-oauth:check` fails while an index is missing.

### Upgrade notes

- Run `php artisan migrate`, or add the two indexes yourself when
  `mcp-oauth.migrations.load` is off. See [UPGRADING](UPGRADING.md#100-rc9).
