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
  commit. If another request finds a still-active grant held by a live claim,
  it immediately disables the binding, Passport tokens and unexchanged codes
  under the same client lock. The interactive routes return 409 while the
  original claim retains the responsibility for product bookkeeping and audit.
  A `GrantStoreContract` on Passport's connection rolls back with a failing
  sink, so the grant stays active and the claim is released for a retry. The
  package independently revokes the existing Passport tokens and unexchanged
  codes. A store that commits on its own keeps the grant revoked: the package
  revokes the tokens at once and completes the revoke from the claim; if that
  fails too, `mcp-oauth:complete-revocations` (scheduled every five minutes)
  takes over the operation once its lease ran out and completes it. The
  claimed revocation paths have exclusive reasons, so a grant revoked with the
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
| `oauth_consent_approved` | the user | the new grant | `client_id`, `redirect_host`, `scopes`, `resources`, and nonempty `sensitive_scopes` |
| `oauth_consent_denied` | the user | null | `client_id`, `redirect_host` |
| `oauth_grant_revoked` | the grant owner for self-revocation, the initiating actor when supplied, or null for unattended revocations | the grant | `client_id`, `redirect_host` (from the approval's consent record), `reason`. Claimed revocations include an opaque `operation_id` UUID. |
| `oauth_refresh_token_reused` | null | the affected grant | `client_id`, `revoked_token_count`, optional `install_id` |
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

## Refresh reuse activity

Register `RecordRefreshTokenReuseListener` to send the existing
`McpRefreshTokenReusedEvent` to the product's `AuditLoggerContract`.

```php
Event::listen(McpRefreshTokenReusedEvent::class, RecordRefreshTokenReuseListener::class);
```

The listener runs after refresh reuse has committed the family revocation.
Log the entry as a security activity whose subject is the public grant ID.
The count includes access and refresh rows revoked in that detection. A repeated
presentation can produce a further detection with a count of zero. A sink
failure can leave an activity entry absent after the credentials are already
revoked. Products with an existing reuse listener can keep it as their single
activity writer. [RFC 9700 §4.14.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2)

## Account and administrator revocation

After the product commits a global sign-out, a two-factor reset or disable,
or an administrator session revocation, call
`RevokeUserOAuthGrantsAction::execute($subject, $reason, actor: $actor)`
synchronously for the account across all its organisations and installations.
The optional `actor` is the initiating user resolved through Passport's user
provider. Omit it or pass `null` for unattended changes. Implement
`AccountGrantStoreContract` on the same bound grant store. Its dedicated
account-wide query runs on the primary and must include grants outside the
selected organisation. Use `SignedOutEverywhere`,
`TwoFactorReset`, `TwoFactorDisabled` or `SessionsRevoked` respectively. The
product's session and factor actions remain responsible for invalidating the
sessions and step-up state. Call from the trusted server-side mutation flow
and handle a failure as incomplete cleanup. The action attempts every grant
and throws `AccountGrantRevocationException` with failures and pending grant
IDs if any remain. Report the incomplete cleanup and retry. The package
clears pending consents and revokes each active grant, its access and refresh
tokens, and unused authorization codes. A short-lived cache version prevents
an in-flight approval from issuing credentials after the account change. Full
account erasure clears this version with the pending requests. Approval holds
the account lock for up to 30 seconds if left by a crashed process. The
account-wide action keeps a longer lease to process multiple grants. A
single-browser sign-out stays separate. The product authorizes account-wide
session revocation, including protected users, and records the initiating
actor on the session or factor activity entry.

The administrator grant route writes `admin_grant` and the current actor.
Pending operations store the grant subject and reason. If the maintenance
command recovers an account security or administrator revocation, completion
uses a null actor and preserves the actor on any grant row already revoked.
Keep the product's step-up and administrator audit entries for attribution in
that case.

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
