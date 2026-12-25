### Changed

- **Erasure** no longer deletes the refresh tokens that Passport's purge left
  without an access token. They name no one, and `mcp-oauth:prune-unused-clients`
  deletes them. The report has no `detached:oauth_refresh_tokens` store any more,
  so `changed()` is 0 for a person with no data.

### Fixed

- **Erasure on MySQL and MariaDB** no longer blocks the token refreshes of other
  users until it commits, and no longer scans both token tables. With 1,300,000
  refresh tokens it takes well under a second. It locks the person's own rows only,
  one by one by primary key, also inside a transaction of the product.
- **`mcp-oauth:prune-unused-clients`** walks Passport's tables by primary key, 1,000
  rows at a time, in the dry run too. On MariaDB each page used to read every
  access token, about an hour for 200,000 rows without an access token; on MySQL
  the dry run took a minute or more.

### Upgrade notes

- Keep `mcp-oauth:prune-unused-clients` scheduled: it is the only job that deletes
  refresh tokens without an access token. Remove any code that reads the
  `detached:oauth_refresh_tokens` store of an `ErasureReport`.
- `McpOAuthEraser::erase()` repeats its pass after the commit. Inside a transaction
  of your own, a failure there throws when everything is already committed and
  stops the remaining after-commit callbacks. See
  [UPGRADING](UPGRADING.md#erasure-runs-a-second-pass-after-the-commit).
