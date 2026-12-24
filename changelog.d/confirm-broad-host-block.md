### Changed

- **Blocking a broad redirect host** now needs `is_confirmed`. For loopback, a bare
  top-level domain with its subdomains and the server's own host,
  `POST mcp-oauth-clients/blocked-hosts` answers 422 with the number of active
  clients the block would revoke. Lifting a block does not restore them.
