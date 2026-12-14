# Audit entries

The package writes one audit entry per security change through the product's
`AuditLoggerContract`. Without a product sink
a no-op logger takes them; `FakeAuditLogger` records them in tests.

## When an entry is written

`record()` runs inside the database transaction of the change it describes,
before the change's event:

- a sink that writes on the change's connection commits or rolls back with
  it, exactly once;
- a sink that throws rolls the change back, no event is dispatched and the
  exception reaches the caller, so a retry starts from the state before it
  (a denial leaves no evidence row, an unblock leaves the host blocked);
- a sink on another connection or outside the database should defer its
  write to the commit if an entry for a rolled-back change matters;
- a Connected apps revoke (the user or the installation deadline) first
  claims its grant's operation in `oauth_pending_revocations`, under the
  client's lock and only while the grant is active: one operation per grant,
  with a five-minute lease, committed on its own. Then, holding the client's
  lock again, it writes the product's `GrantStoreContract`, the binding, token
  and code changes and the entry, and deletes the operation in the same
  commit. A second request for the same grant while the lease runs records
  nothing and leaves the revoke to the claim.
  A `GrantStoreContract` on Passport's connection rolls back with a failing
  sink, so the grant stays active, the claim is released and a retry starts
  over. A store that commits on its own keeps the grant revoked: the package
  revokes the tokens at once and completes the revoke from the claim; if that
  fails too, `mcp-oauth:complete-revocations` (scheduled every five minutes)
  takes over the operation once its lease ran out and completes it. Only
  Connected apps revokes with `user` and `expired`, so a grant revoked with the
  operation's reason was revoked by it and gets the bookkeeping and the entry;
  one still active is revoked then, and one revoked for another reason or gone
  gets no entry. Retention keeps every grant revoked since the oldest open
  operation;
- exactly one entry per Connected apps revoke holds for a sink on Passport's
  connection, which commits with the operation's deletion. A sink elsewhere can
  keep an entry from an attempt that rolled back and see the completion write
  it again (deduplicate on the grant id), and a sink that defers its write to
  the commit can lose it if it fails after the commit. Events follow the
  commit at most once;
- an RFC 7009 refresh revoke takes the client lock, then writes the product
  grant before the binding, tokens and audit entry. The refresh row is
  removed in the same commit as the entry. When a separate store commits the
  grant and the Passport write fails, the package reports the failure and
  retries. If the retry also fails, resubmitting the refresh token completes
  the bookkeeping. The revoked grant already prevents further access.

| Change | Transaction on | Then dispatched |
| --- | --- | --- |
| Consent approved | the package's connection, with the default one nested | `McpConsentApprovedEvent` |
| Consent denied | the package's connection | `McpConsentDeniedEvent` |
| Grant revoked from Connected apps, at the installation deadline, or by the client (RFC 7009 refresh token) | Passport's | `McpGrantRevokedEvent`, `McpTokenRevokedEvent` |
| Client blocked | Passport's | `McpClientBlockedEvent` |
| CIMD credentials revoked by the incident sweep or a changed document | Passport's | none |
| Client organisation reassigned | Passport's | `McpClientOrganisationReassignedEvent` |
| Redirect host blocked, unblocked | the package's | `McpRedirectHostBlockedEvent`, `McpRedirectHostUnblockedEvent` |
| OAuth switched on or off | the default connection; the entry is written before the product's store | `McpOAuthEnabledEvent`, `McpOAuthDisabledEvent` |

## Entries

Properties hold ids, hosts and choices only: never a token, code, verifier,
callback URL, authorization header or request body. The causer is the
`Authenticatable` who acted, or null for a client or the system.

| Event | Causer | `grantId` | Properties |
| --- | --- | --- | --- |
| `oauth_consent_approved` | the user | the new grant | `client_id`, `redirect_host`, `scopes`, `resources` |
| `oauth_consent_denied` | the user | null | `client_id`, `redirect_host` |
| `oauth_grant_revoked` | the user (Connected apps) or null (RFC 7009 or expiry) | the grant | `client_id`, `redirect_host` (from the approval's consent record; null once purged), `reason` (`user`, `client` or `expired`); from Connected apps and expiry also `operation_id`, the operation row's id |
| `oauth_client_blocked` | the admin | null | `client_id` |
| `oauth_cimd_credentials_revoked` | null (the operator command or a refetch) | null | `client_id`, `cause` (`operator`, `metadata_document_changed` when a refetched document changes its callbacks or grant types, `metadata_document_client_id_mismatch` when a refetched document names another `client_id` (CIMD draft §6.1), `companion_definition_changed` when a shipped Companion definition changes) |
| `oauth_client_organisation_reassigned` | the actor when supplied, otherwise null | null | `client_id`, `previous_organisation_id`, `organisation_id` (null denotes global ownership) |
| `oauth_redirect_host_blocked` | the admin | null | `host`, `match_mode` |
| `oauth_redirect_host_unblocked` | the admin | null | `host` |
| `mcp_oauth_enabled`, `mcp_oauth_disabled` | the admin, or null | null | none |

An RFC 7009 revoke of an access token leaves the grant in place and writes no
entry; `McpTokenRevokedEvent` reports it.

When consent or a revocation concerns an installation, the audit entry includes
its `install_id`. The associated Laravel events expose the same identifier as
`installId`, including the refresh-reuse event.

## Keeping the 1.5 activity log

A product that already logs OAuth activity under the 1.5 names (Externa's
`api-keys` log) keeps those names and property shapes in its sink; the
package never writes the activity log itself. The adapter maps:

| Package entry | 1.5 activity event | Properties the adapter writes |
| --- | --- | --- |
| `oauth_consent_approved` | `oauth_authorized` | `oauth_client_id` from `client_id`, `redirect_host`, `scopes`; `name`, `role_id` and `collection_slugs` from the product's own grant found by `grantId` (also the `performedOn` subject) |
| `oauth_grant_revoked` | `oauth_revoked` | `oauth_client_id` from `client_id`, `name` and `scopes` from the product's grant, and `reason` (`client` for an RFC 7009 revoke, `user` for Connected apps) |
| `oauth_client_blocked` | `oauth_client_blocked` | `oauth_client_id` from `client_id`, `name` from the Passport client |
| `oauth_redirect_host_blocked` | `oauth_redirect_host_blocked` | `host` |
| `oauth_consent_denied`, `oauth_cimd_credentials_revoked`, `oauth_redirect_host_unblocked`, `mcp_oauth_enabled`, `mcp_oauth_disabled` | none in 1.5 | new events; log them under these names or drop them |

Each 1.5 entry is written once: the package records each change once, and
the 1.5 actions that wrote these entries are replaced by the package's.
