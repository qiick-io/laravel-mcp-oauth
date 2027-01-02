### Fixed

- **Bounded reads.** Export, erasure, client deletion, token family and grant revocation, resource token revocation, `mcp-oauth:complete-revocations`, Connected apps lookups, the host block list and the subject attribution check now read growing sets a page of primary keys at a time (1,000 rows per statement) instead of in one query. Results, report counts, events and return shapes are unchanged; export rows of each store now come in primary-key order.
