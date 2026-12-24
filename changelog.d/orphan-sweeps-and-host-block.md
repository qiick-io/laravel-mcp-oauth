### Fixed

- **Pruning and erasure on large PostgreSQL databases.** `mcp-oauth:prune-unused-clients`
  and every erasure no longer hang once the Passport token tables pass roughly
  40,000 rows. Orphaned rows are found with anti-joins and deleted 1,000 at a time.
- **Blocking a redirect host with many clients.** The sweep reads the blocklist
  once instead of once per active client. A match is checked against the live
  blocklist before the client is revoked.
