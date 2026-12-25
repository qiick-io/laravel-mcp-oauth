### Changed

- **`mcp-oauth:check`** warns about a default port in `APP_URL`, such as
  `https://host:443`: it becomes part of the issuer, which clients compare as an
  exact string.

### Fixed

- **README.** The steps for Access's resource grant migration work in a new app,
  and no longer ask for an index on `oauth_access_tokens.client_id` that the
  published blueprint already adds.
- **Blocking a broad host** that revokes one client says "1 active client".
