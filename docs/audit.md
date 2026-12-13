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
- a grant revoke writes the product's `GrantStoreContract` last, after the token
  changes and the entry, holding the client's row lock: a failing sink
  leaves the grant active even in a store that commits on its own, and two
  concurrent revokes of one grant record one entry and one event. If
  Passport's transaction fails after such a store committed (its commit),
  the tokens and the entry are written again in a new transaction and the
  failure is reported: the revoke completes forward. A `GrantStoreContract` on
  Passport's connection keeps all of it in one commit.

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
| `oauth_grant_revoked` | the user (Connected apps) or null (RFC 7009 or expiry) | the grant | `client_id`, `redirect_host` (from the approval's consent record; null once purged), `reason` (`user`, `client` or `expired`) |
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
