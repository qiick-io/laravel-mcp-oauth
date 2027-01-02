# Changelog

All notable changes to **laravel-mcp-oauth** (`qiick/laravel-mcp-oauth`) are
documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0-rc.15] - 2027-01-02

### Security

- Protect OAuth signing keys, pending consent and revocation data, and test credential histories from diagnostic dumps, serialization, exception traces, and logs.

### Upgrade notes

- Read `$page->authToken` explicitly when building custom consent form props. Generic JSON encoding omits it.
- Run `php artisan mcp-oauth:check` after upgrading. No migrations or configuration changes are required. Consent pages and OAuth failure reports refuse PHP serialization, reported exceptions carry redacted messages and traces, and the `operation_id` of claimed revocation audit entries is an opaque UUID. See [UPGRADING](UPGRADING.md#100-rc15) for the JSON shapes and the remaining boundaries.

## [1.0.0-rc.14] - 2027-01-01

### Added

- Account security revocations can record the initiating actor on OAuth grants and in audit entries and revocation events.

### Upgrade notes

- Run `php artisan mcp-oauth:check` after upgrading. No migrations or configuration changes are required. See [UPGRADING](UPGRADING.md#100-rc14) for deployment steps and actor attribution.

## [1.0.0-rc.13] - 2026-12-31

### Fixed

- **Audience column check.** `mcp-oauth:check` and the admin switch fail when `oauth_access_tokens.audience` is missing, instead of the token endpoint answering 503 on every code exchange. See [UPGRADING](UPGRADING.md#mcp-oauthcheck-checks-the-audience-column).

### Security

- **Database errors in erasure and export.** `McpOAuthEraser` and `McpOAuthExporter` now also hide a `DeadlockException` or any other `PDOException`, not only a `QueryException`, so a deadlock inside the caller's transaction no longer carries the user key in its message.
- **Refresh token rotation.** The token endpoint always rotates refresh tokens, even with `Passport::$revokeRefreshTokenAfterUse = false`, and `mcp-oauth:check` fails on that setting while the product MCP flag is set. See [UPGRADING](UPGRADING.md#refresh-token-rotation-is-always-on).
- **Signing key during `/mcp` authentication.** The request memo holds only the public verification keys, so a product adapter or error reporter that dumps the request no longer sees the private signing key. The key ring keeps the private key in a `SensitiveParameterValue`, so dumps, `var_export()`, array casts and JSON never show it and `serialize()` refuses it.

## [1.0.0-rc.12] - 2026-12-31

### Changed

- **Project governance.** The governance and contribution guides document maintainer responsibilities and private reporting. The code of conduct includes the full Contributor Covenant 2.1.

- **Public API.** Document how MCP OAuth off matches fleet convention F3: admin-switch gating, 404 parity with unregistered routes for registered methods, and 405 only when OAuth is on.

- **Standards sync.** Pinned app-ui to `191068cc` (visible agent markers, app-ui #526). HTML maintainer notes in `SECURITY.md` and `CODE_OF_CONDUCT.md` are plain text for Instituta.

### Fixed

- **OAuth client registration.** Client metadata and redirect URIs reject raw spaces, control characters, invisible formatting characters, ports outside 1–65535, ports with leading zeroes, repeated trailing dots, and trailing dots on loopback hosts (#230).

### Upgrade notes

- Update from `1.0.0-rc.11`. Stored clients with a redirect URI that fails the
  stricter parsing are treated as blocked. See [UPGRADING.md](UPGRADING.md#1000-rc12).

## [1.0.0-rc.11] - 2026-12-27

### Changed

- The README links to the security policy, and the release history covers RC1 and RC2 (#233).

### Security

- Harden MCP OAuth host policy enforcement.

### Upgrade notes

- Update from `1.0.0-rc.10` and reapply existing MCP OAuth host blocks. See [UPGRADING.md](UPGRADING.md#1000-rc11).

## [1.0.0-rc.10] - 2026-12-27

### Changed

- `Bridge\FamilyRevokingRefreshTokenRepository` is now internal and outside the public API for `1.0.0`.

- **Consent is bound to the browser by default.** `mcp-oauth.bind_consent_to_browser` now defaults to `true`: the first `GET /oauth/authorize` redirects to a continuation and sets the `__Host-mcp-oauth-consent` cookie, which every consent step then requires. A product that set the key changes nothing.

- **Erasure** no longer deletes the refresh tokens that Passport's purge left
  without an access token. They name no one, and `mcp-oauth:prune-unused-clients`
  deletes them. The report has no `detached:oauth_refresh_tokens` store any more,
  so `changed()` is 0 for a person with no data.

- **README.** The client administration routes act on the whole instance, so the permission middleware you name for `McpOAuthAdminRoutes::register()` must be an instance-level one. `docs/public-api.md` lists the default port warning of `mcp-oauth:check`.

- Five methods that only the package calls are now `@internal` and outside the public API for `1.0.0`: `McpOAuthRoutes::servingProblems()`, `laravelMcpOAuthRouteNames()` and `foreignPassportRouteNames()`, and `RetiredEnvironmentGuard::retiredSwitches()` and `presentVariables()`. `mcp-oauth:check` reports what they return.

- **`mcp-oauth:check`** warns about a default port in `APP_URL`, such as
  `https://host:443`: it becomes part of the issuer, which clients compare as an
  exact string.

- **Support policy.** `SECURITY.md` says how long a major version is supported. The current major version gets every fix. The previous one gets security fixes for 6 months after the next one ships, and never past the end of security support of the newest Laravel version it supports. New Laravel versions are added in minor releases.

### Fixed

- **Failed refresh.** A refresh is one database transaction now. A lock wait
  timeout, a deadlock or a lost connection halfway used to leave the old tokens
  revoked with nothing issued, so the client's retry counted as reuse and
  revoked the whole grant. The old pair now stays valid and the retry works.
  A refresh token presented again after a refresh that succeeded is still reuse.
- **`POST /oauth/token`** answers 503 `temporarily_unavailable` as JSON instead
  of the framework's 500 when the database fails while it issues tokens.

- **Erasure on MySQL and MariaDB** no longer blocks the token refreshes of other
  users until it commits, and no longer scans both token tables. With 1,300,000
  refresh tokens it takes well under a second. It locks the person's own rows only,
  one by one by primary key, also inside a transaction of the product.
- **`mcp-oauth:prune-unused-clients`** walks Passport's tables by primary key, 1,000
  rows at a time, in the dry run too. On MariaDB each page used to read every
  access token, about an hour for 200,000 rows without an access token; on MySQL
  the dry run took a minute or more.

- **README.** The steps for Access's resource grant migration work in a new app,
  and no longer ask for an index on `oauth_access_tokens.client_id` that the
  published blueprint already adds.
- **Blocking a broad host** that revokes one client says "1 active client".

- **Discovery documents** answer 404 to every method while OAuth is off, like a
  path that does not exist. `POST`, `PUT`, `PATCH` and `DELETE` answered 405 and
  `OPTIONS` 200, which showed that the package is installed. With OAuth on, a
  plain `OPTIONS` now answers 405, like the other endpoints; CORS preflights are
  still answered by Laravel's `HandleCors`.

- **`RevokeConnectedAppAction::execute()`** throws `AuthorizationException` for a
  grant that is not the given user's own. It used to revoke it and record the
  user as the one who revoked their own grant, unless the caller had checked.

### Security

- **`/mcp` challenge.** A line break or NUL in a product-supplied `error_description` or `scope` becomes a space in `WWW-Authenticate`, so the value stays on one header line.

- **Client registration.** `contacts`, `software_id` and `software_version` follow the client name's rule: a value with control or invisible formatting characters (a line break, a right-to-left override, a zero-width space) is refused with `invalid_client_metadata`. The consent page shows these self-asserted values in its Advanced section.

- **Dependency minimums.** The package requires `qiick/laravel-outbound:^1.0.0-rc.6` and `qiick/laravel-access:^1.0.0-rc.9`. Outbound releases up to rc.5 are affected by [GHSA-47xv-f877-7fwf](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-47xv-f877-7fwf), [GHSA-r3pv-xv7j-p946](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-r3pv-xv7j-p946) or [GHSA-rhg7-5ff2-679h](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-rhg7-5ff2-679h). Access releases up to rc.8 are affected by [GHSA-8x9w-22g5-6xwx](https://github.com/qiick-io/laravel-access/security/advisories/GHSA-8x9w-22g5-6xwx) or [GHSA-cp83-pm58-gq9c](https://github.com/qiick-io/laravel-access/security/advisories/GHSA-cp83-pm58-gq9c).

- **Redirect URIs.** Reject bracketed redirect hosts that canonicalise to IPv4.

### Upgrade notes

- Clients with a redirect host the new check refuses must register again. See [UPGRADING](UPGRADING.md#redirect-uri-hosts).

- Listeners of Passport's `AccessTokenCreated`, `AccessTokenRevoked` and
  `RefreshTokenCreated` now run inside the refresh transaction. Dispatch queued
  jobs from them with `afterCommit()`. Update monitoring that expects the 500.

- A product that never set `bind_consent_to_browser` gets the binding. Set it to `false` only for a plain-HTTP localhost issuer. See [UPGRADING](UPGRADING.md#consent-is-bound-to-the-browser-by-default).

- Keep `mcp-oauth:prune-unused-clients` scheduled: it is the only job that deletes
  refresh tokens without an access token. Remove any code that reads the
  `detached:oauth_refresh_tokens` store of an `ErasureReport`.
- `McpOAuthEraser::erase()` repeats its pass after the commit. Inside a transaction
  of your own, a failure there throws when everything is already committed and
  stops the remaining after-commit callbacks. See
  [UPGRADING](UPGRADING.md#erasure-runs-a-second-pass-after-the-commit).

## [1.0.0-rc.9] - 2026-12-24

### Added

- **Connected apps API.** `ConnectedAppsService` and `RevokeConnectedAppAction` are
  public, so a product can render its own Connected apps page without internal
  classes. `ConnectedAppsService::pendingRevocationsOf()` tells which grants have
  a revocation in progress. See
  [Connected apps pages of your own](docs/public-api.md#connected-apps-pages-of-your-own).

### Changed

- **Contributing:** a pull request now records its changes in its own file in `changelog.d/` instead of `CHANGELOG.md`. The release pull request folds the files into the new version section. CI fails when a pull request adds lines under `[Unreleased]`.

- **Blocking a broad redirect host** now needs `is_confirmed`. For loopback, a bare
  top-level domain with its subdomains and the server's own host,
  `POST mcp-oauth-clients/blocked-hosts` answers 422 with the number of active
  clients the block would revoke. Lifting a block does not restore them.

- **Per-client lookups.** A new migration indexes `client_id` on Passport's
  `oauth_access_tokens` and `oauth_auth_codes`, so blocking, deleting or purging
  a client no longer scans them. `mcp-oauth:check` fails while an index is missing.

- **`mcp-oauth:check`** fails while OAuth is on and `passport.guard` is not a
  session guard, which made the authorization page answer 500. It warns about
  the `array` cache store, with which no consent can be approved, and about
  upper case in the scheme or host of `APP_URL`.
- **`mcp_path`** with a dot segment such as `../admin` is refused at boot.

### Fixed

- **Cache store down:** register, authorize, token, revoke and `/mcp` answer 503
  `temporarily_unavailable` instead of 500 while the cache store is unreachable. The
  failure is reported to the application's exception handler.

- **Consent page:** the authorization routes send `frame-ancestors 'none'` once. The
  package repeated the policy that laravel/mcp already adds to these routes.
- **OAuth off:** `/oauth/authorize` answers exactly like a missing path. Its 404 no
  longer carries the framing headers.

- **Pruning and erasure on large PostgreSQL databases.** `mcp-oauth:prune-unused-clients`
  and every erasure no longer hang once the Passport token tables pass roughly
  40,000 rows. Orphaned rows are found with anti-joins and deleted 1,000 at a time.
- **Blocking a redirect host with many clients.** The sweep reads the blocklist
  once instead of once per active client. A match is checked against the live
  blocklist before the client is revoked.

- **Erasure and export** refuse an empty or whitespace-padded user key instead of
  returning a report with no rows.
- **README:** the install steps name the Access wiring that `composer require`
  needs, and say when `mcp-oauth:check` exits 1 while OAuth is off.

### Upgrade notes

- Run `php artisan migrate`, or add the two indexes yourself when
  `mcp-oauth.migrations.load` is off. See [UPGRADING](UPGRADING.md#100-rc9).

## [1.0.0-rc.8] - 2026-12-23

### Upgrade notes

- Update the Composer pin and check any client that sends `prompt=none`. See
  [UPGRADING](UPGRADING.md#100-rc8).

### Security

- `prompt=none` returns its OAuth error to the client only when the signed-in
  user has an active grant for that client. Other requests get a local 400
  `interaction_required` (#191,
  [GHSA-hfwj-wjw8-8w2w](https://github.com/qiick-io/laravel-mcp-oauth/security/advisories/GHSA-hfwj-wjw8-8w2w)).
- `prompt=none` treats an expired installation grant like a revoked one and
  answers with the local 400 `interaction_required` (#192).

### Changed

- README and install docs no longer pin the current release candidate. The
  first install command lists MCP OAuth, Access and Outbound with `^1.0@rc`
  until `1.0.0`. The Packagist badge includes prereleases (#189).
- Code comments and CONTRIBUTING no longer cite private design documents
  (#190).

## [1.0.0-rc.7] - 2026-12-22

Security: fixes GHSA-m87h-48h8-j552

### Upgrade notes

- Update the Composer pin and Passport purge schedule. See
  [UPGRADING](UPGRADING.md#100-rc7).

## [1.0.0-rc.6] - 2026-12-21

### Upgrade notes

- Bind the product's admin switch before upgrading, remove retired published switches and verify any pinned MCP spec revision. See [UPGRADING](UPGRADING.md#100-rc6).

### Changed

- Require a bound admin setting for MCP OAuth. Wired products can keep OAuth
  enabled by default and let administrators turn it off in the UI.

### Fixed

- Reject impossible calendar dates in `mcp-oauth.spec_revision` at boot.
- Allow application and maintenance boots with retired published OAuth or CIMD
  keys. OAuth stays off until those keys are removed.
- Make `mcp-oauth:prune-revoked --dry-run` count approvals that expire during
  reconciliation and account for bindings already removed by the client purge.

## [1.0.0-rc.5] - 2026-12-20

### Upgrade notes

- From `1.0.0-rc.4`, bump the Composer pin to `1.0.0-rc.5` and restart
  long-lived workers. Existing authorization codes and refresh tokens issued
  under the default key are refused after the cutover. MCP clients must
  re-authorize once. See [UPGRADING.md](UPGRADING.md#1000-rc5).

### Changed

- **Breaking for RC credentials on the default key.** Authorization codes and
  refresh tokens now use a domain-separated Defuse key derived from `APP_KEY`,
  removing per-request password stretching. Clients with existing codes or
  refresh tokens must re-authorize once. Explicit host string keys keep the
  existing path. See [UPGRADING.md](UPGRADING.md#passport-token-encryption).

### Fixed

- Update the pinned Scorecard workflow to read Git-tracked files, including
  `SECURITY.md`, which is excluded from source exports.

## [1.0.0-rc.4] - 2026-12-17

### Upgrade notes

- From `1.0.0-rc.3`, bump the Composer pin to `1.0.0-rc.4`. There is no
  config, schema, export or contract change. See
  [UPGRADING.md](UPGRADING.md#1000-rc4).

### Changed

- `SECURITY.md` follows the fleet policy: a supported-versions table with an
  end date per stable line (the `1.x` date is set when `1.0.0` ships), a
  security-updates section, and a CVE ID on every published advisory.
- Releases attach a source archive with build provenance and an SBOM
  attestation, verifiable with `gh attestation verify`.
- CI checks REUSE licensing on every change, and pull request titles accept
  the `security` type.
- The public class, method and config names that differ from the fleet naming
  rules are kept for `1.x` as a recorded exception (ADR 0011). No name changed.

## [1.0.0-rc.3] - 2026-12-15

### Added

- Opt-in browser-bound OAuth consent, approval step-up and a top-level frame
  check helper for product consent components.
- Explicit selection and grant evidence for sensitive product scopes.
- Account security revocation action, refresh reuse activity listener,
  30-day Connected apps history and opt-in organisation grant oversight.

### Fixed

- Account security revocation attempts every grant and reports incomplete
  revocations. Held operations disable credentials while bookkeeping finishes.
- Browser-bound consent gives the rendered page its own decision window and
  accepts an upstream Basic challenge with a valid application session.

### Upgrade notes

- From `1.0.0-rc.2`, bump the Composer pin to `1.0.0-rc.3` and adopt the
  consent and grant lifecycle protections (browser-bound consent, sensitive
  scopes, account revocation, Connected apps history). No schema migration.
  See [UPGRADING.md](UPGRADING.md#1000-rc3).
- From a beta, follow the full release-candidate path in
  [UPGRADING.md](UPGRADING.md) (Access and Outbound `^1.0`, admin switches,
  Companion and revocation contracts, pending-revocation migration).

## [1.0.0-rc.2] - 2026-12-15

### Added

- `RetiredEnvironmentGuard` allow-lists build and maintenance Artisan commands
  (`package:discover`, config / optimize / view / route / event cache clears,
  `migrate:status`, `*:upgrade`, plus `allowCommands()`) while retired
  `MCP_OAUTH_*` switches remain set, so Composer `post-autoload-dump` and
  product upgrades can run. Ordinary boots still refuse; OAuth stays forced
  off until the variables are removed.
- Optional `BatchGrantLookupContract`: a product implements it on its
  `GrantStoreContract` binding to read grants in bulk during consent
  retention. A store using the original contract receives one `find()` call
  per distinct grant.
- `McpOAuthServer::userPseudonym()` derives the pseudonym that OAuth events
  use for `userIdentifier` and `actorIdentifier` from a known Passport user key.

## [1.0.0-rc.1] - 2026-12-14

### Added

- Root `llms.txt` and a README "what / who / not for" section so agents, GitHub and Packagist share one description.

### Changed

- `MCP_OAUTH_COMPANION_ENABLED` and `MCP_OAUTH_REVOCATION_ENABLED` are removed.
  Products bind the new `CompanionSwitchContract` and `RevocationSwitchContract`
  to audited admin settings. Unbound, the config defaults apply (Companion off,
  revocation on). `oauth/revoke` is always registered and answers 404 for every
  method, before the rate limiter, while revocation is off. Rebuild the config
  and route caches when upgrading. See
  [UPGRADING](./UPGRADING.md#companion-and-revocation-switches-admin-settings-not-env).

### Fixed

- The pending authorization request no longer lives in the session. With the
  `cookie` session driver, the serialized request made the encrypted session
  cookie larger than the 4,096-byte browser limit (RFC 6265 §6.1), so the
  browser kept the previous cookie and the consent preview and Connect answered
  403. The session now holds only Passport's `authToken`. The request and the
  record of the rendered page are cached per user, encrypted with the
  application key, under a hash of that token, for ten minutes. A
  decision, a refusal or logout forgets its page; `McpOAuthEraser` forgets all
  of the person's (`cache:pending-authorization`). Every write and the erasure take a
  per-user cache lock, so an update in flight cannot write an erased entry
  back. A write already in flight when the eraser returns can still store one
  encrypted entry; no read uses it once the user row is deleted, and it expires
  within ten minutes. The cache store must be shared by every web replica and
  support locks.
  A parallel decision
  that loses the claim no longer deletes the pending request the claimant may
  still release.

- Every `oauth/*` route also answers 404 to Laravel 13's `QUERY` method while OAuth
  (or, for `oauth/revoke`, revocation) is off, instead of a 405 that revealed the
  disabled endpoint. With it on, `QUERY` gets the same 405 as the other methods.
- The optional consent preview (`oauth/authorize/effective-access`) answers 404 to
  every method while OAuth is off, like the other `oauth/*` routes. Before, the
  router answered `QUERY` with 405 and synthesized an `OPTIONS` response with
  `Allow`, both before the off-gate. With OAuth on, methods other than GET and
  HEAD get 405.
- Connect on the default Inertia consent page works when the product shares
  deferred props. Inertia loaded them with a second `GET /oauth/authorize`,
  which started a new pending request, so the approval was refused with 403.
  The consent page now carries no deferred or live reload metadata, wherever
  those props sit.
- A browser navigation (`Sec-Fetch-Dest: document`) to a refused
  authorization request gets the product's error page instead of a JSON body,
  and an Inertia visit gets a full page load of it. Other clients keep the
  JSON error.
- Approve and Deny claim the pending request atomically, so two parallel
  posts of one consent page cannot both record a decision. Once the decision
  has committed the claim stays used, even if a consent event listener throws.
- The admin, CIMD, Companion and revocation switches are resolved from the
  current request's container, so a scoped product binding is honoured in a
  long-lived worker (Octane) instead of the container the server was built in.
- `mcp_enabled` is parsed as a boolean: `off`, `no` and `false` are off.
- A refused CIMD refetch (any non-200, wrong media type, invalid document)
  suspends the client instead of revoking every user's grant. A refetched
  document that changes its callbacks or grant types revokes through the
  grant store and the audit log (`cause` on `oauth_cimd_credentials_revoked`),
  and so does one naming another `client_id` (CIMD draft §6.1). An outage
  never lifts the suspension; only a valid document does.
- CIMD client names follow the DCR name rule, so a blank-looking name falls
  back to the document host. Consent records keep the shown `client_name` and
  `metadata_document_host`.
- A CIMD client can revoke its own tokens while CIMD is switched off.
- Switching OAuth on is refused while the product flag is off or the schema
  check fails; the readiness probe reports `issuer`. `mcp-oauth:check` warns
  when the CIMD fetcher is not the package's guarded one.
- Blocking a client, reassigning its organisation and the CIMD credential
  sweep call `GrantStoreContract::revokeAllForClient()` right after the
  client's metadata lock, before any Passport row is written. A product that
  locks its grant rows and then deletes Passport rows (an account erasure) now
  takes the shared rows in the same order, so the two can no longer deadlock.
  A grant store that commits on its own can leave grants revoked when a later
  step fails; the action is idempotent and a retry completes it.
- Revoking a Connected app (by the user or on installation expiry) calls
  `GrantStoreContract::revoke()` right after the client's lock, before any
  binding, token, code or audit write, in the same order as account erasure.
  It first claims the grant's operation in the new `oauth_pending_revocations`
  table (run the migration): one per grant, under the client's lock, only
  while the grant is active, with a five-minute lease. Should a grant store that
  commits on its own keep the grant revoked while a later step fails, the
  package completes the revoke from the claim at once or, once the lease ran
  out, in the new `mcp-oauth:complete-revocations` command (scheduled every five
  minutes). A grant revoked with the operation's reason gets exactly one audit
  entry for a sink on Passport's connection; one revoked for another reason or
  gone gets none. `find()` must return the reason a revoked grant was given.
  `mcp-oauth:prune-revoked` keeps the grants revoked since the oldest open
  operation. The entry gains `operation_id`. A client without metadata is now
  locked through its lock row in that table instead of its `oauth_clients` row,
  which account erasure reads with shared locks after locking the product grant.
- The two hand-built 429s, the `/mcp` failure brake and the CIMD registration
  quota, send `RateLimit-Policy` and `RateLimit`
  (draft-ietf-httpapi-ratelimit-headers-12; policies `"mcp-auth-failures"` and
  `"mcp-oauth-cimd-registration"`) next to `Retry-After`. Bodies are unchanged.
- Revoking an access token with managed signing keys revokes it; the
  verifier refused the token without its `Bearer` scheme and the endpoint
  answered 200 without revoking.
- A non-UUID Passport client id no longer reaches PostgreSQL's uuid
  `oauth_client_metadata.client_id` column when a token is issued or bound.
- Connected apps disconnects revoke Passport access and refresh tokens even
  when the grant or binding bookkeeping fails and must be retried.
- `mcp-oauth:check` rejects incompatible package tables and checks the Access
  schema, Passport connection and binding column, and integer session user keys
  when OAuth is on.
- Composer requires Laravel Access and Outbound `^1.0`.
- CIMD registration returns HTTP 429 with `Retry-After` when a caller exceeds
  the daily address quota.
- Redirect host blocks affect only package-registered clients. Authorization,
  token and revocation limits are scoped by caller address and client.
- Consent writes use the Passport session guard. Grant binding checks use
  the primary database.
- Readiness checks installed package column types and declared lengths,
  including the host schema when OAuth is disabled.
- OAuth events expose the JWT subject pseudonym for users and actors.
- RFC 7009 and token or code reuse revoke the product grant before writing
  the binding and Passport tokens.
- Bound the daily scan of open approvals, remove client lock rows with pruned
  clients, and reuse blocklist and key reads within MCP authentication.
- Return 404 for malformed admin route IDs and test PostgreSQL 18 in CI.
- Add signing key timestamps and schema versions for signing keys and pending
  revocations through additive migrations.
- Authorization, consent, token exchange, refresh and revocation read client
  and credential state from the primary so replica lag cannot serve stale state.

### Removed

- Remove `OAuthUserResolverContract` and the redundant or deprecated
  `RedirectUriGuard` methods `isAllowedScheme()`, `areExactlyEqual()` and
  `clientHasExactRedirectUri()`.
- Retired OAuth, CIMD and client organisation trigger environment switches
  stop boot with upgrade instructions.

### Added

- Provision encrypted Passport signing keys in the shared database when no
  external keys are configured. `mcp-oauth:check` verifies key usability, and
  `mcp-oauth:rotate-keys` rotates with a public JWKS overlap for issued tokens.
- `Export\McpOAuthExporter` answers GDPR access and portability requests
  (fleet F37): `export($userId, $userPublicId, $publicIds)` returns the rows
  the eraser would change, per store, with its GDPR basis (`observed` for all), without
  credential ids or internal keys; a host block the person only authored is
  exported as a reference (public id, action, time). The eraser and the exporter share one
  subject selection, and an export conformance test (X1–X6) keeps them in step.
- Consent records store the fleet request id (the http-basics `request_id`
  context) in `correlation_id`; an id longer than 128 characters is left out,
  never cut.

### Changed

- `GrantStoreContract::revoke()` returns `bool`: whether this call moved the
  grant from active to revoked, decided by the write itself. Implementations
  declaring `: void` must change (see UPGRADING). A Connected apps revoke records
  its entry only for a transition it made, and rolls the entry back when an
  erasure deleted its operation before the commit.
- MCP access tokens follow RFC 9068: header `typ` `at+jwt`, `iss`, `aud` set to
  the selected resource, a pseudonymous `sub`, `client_id` and `scope`, in
  every signing key mode. `AccessTokenAuthenticator` refuses a token whose
  `typ`, `iss` or `aud` does not match, so tokens issued before the upgrade
  must be refreshed. `client_id` is a CIMD or Companion client's URL. Passport's
  `api` guard refuses MCP tokens, old and new, with MCP OAuth on or off.
  Revocation matches the client on the token row and still accepts a
  pre-upgrade token.
- **Breaking:** `MCP_OAUTH_ENABLED` and the `enabled` config key are removed.
  OAuth is on by default and only the product admin setting behind
  `AdminSwitchContract` turns it off (`true` while unset, `false` when
  unreadable or throwing; unbound counts as on). The binding is resolved on
  every read. Until the product sets `mcp_enabled`, the package stays inert.
  `mcp-oauth:check` reports the setting and warns while it is unbound or a
  published config still sets `enabled`.
- **Beta reset required.** Recreate the package tables from the create
  migrations and have clients consent again. The create migration owns the
  optional organisation guard and there is no forward beta migration. See
  [the upgrade instructions](UPGRADING.md).
- Package timestamps are stored in UTC. Grant bindings now carry a row
  version, optional metadata, a retirement reason and an update timestamp.
  Companion adapters receive an algorithm-tagged key thumbprint.
- Consent rows carry translation keys. The page receives pairing and operator
  information as structured props. Public booleans and the default Passport
  binding column were renamed as documented in the upgrade instructions.
- Client ownership transfers record an audit entry with the actor when supplied
  and emit a UUID-only event after commit. DCR and CIMD registration apply
  daily address quotas.
- **Breaking (schema, pre-release):** every date column is `dateTime`, past
  events and `created_at` / `updated_at` included (MySQL `TIMESTAMP` ends in
  2038). `oauth_consent_records.created_at` and
  `oauth_auth_code_exchanges.created_at` have no database default: the models
  write them in UTC. `correlation_id` widens to 128 characters. The
  identifier columns `user_identifier`, `correlation_id`, `auth_code_id`, the
  blocked `host` and the client metadata URL digest take a binary NO PAD
  collation on MySQL and MariaDB. `created_at` and
  `updated_at` of `oauth_client_metadata` and `oauth_blocked_redirect_hosts`
  are NOT NULL. `oauth_consent_records` gains an indexed, nullable
  `organisation_id`, written from the organisation chosen at approval when it
  is a UUID. The `create_` migrations are edited in place; see UPGRADING.md.
- **Breaking:** `MCP_OAUTH_LOAD_MIGRATIONS` becomes `MCP_OAUTH_MIGRATIONS_LOAD`
  (the fleet `<PACKAGE>_MIGRATIONS_LOAD` form; the config key stays
  `migrations.load`), and `mcp-oauth:purge-revoked` becomes
  `mcp-oauth:prune-revoked` (the fleet retention verb). No aliases: the old
  variable, if still set, stops the config from loading with an error.
- **Breaking:** the package's own route names move from `mcp.oauth.*` (the
  laravel/mcp namespace) to `mcp-oauth.*`: `mcp-oauth.register`,
  `mcp-oauth.revoke`, `mcp-oauth.authorization-server[.mcp]` and
  `mcp-oauth.protected-resource[.mcp]`. Paths and `passport.*` names are unchanged.
- **Breaking:** `GrantStoreContract::revokeAllForClient()` takes a third
  argument, `RevocationReasonEnum $reason` (`Admin` when a client is blocked),
  like `revoke()`.
- **Breaking:** `McpRevokedRecordsPurgedEvent` and `McpUnusedClientsPrunedEvent`
  carry `\DateTimeImmutable $cutoff` instead of `string $cutoffIso8601`.
- `mcp-oauth:prune-unused-clients` also deletes client metadata whose Passport
  client was deleted outside the package, with that client's Passport codes
  and tokens, never the client row, and each delete only while the client
  is still absent (the cascade; no foreign key is possible because a published
  Passport migration runs after the package's), and `mcp-oauth:check` reports
  how many such rows exist, or that it cannot tell before the tables exist.
- Export and erasure act on one user provider (`mcp-oauth.subject_provider`,
  else `auth.guards.api.provider`) and throw
  `AmbiguousSubjectAttributionException` before touching anything while the
  Passport clients do not tie a user key to one person; `mcp-oauth:check`
  reports why. They cover the person's credentials of every existing client,
  registered or not, one statement per table (the export flags
  `client_registered`), and compare keys and token links exactly on SQLite.
- Credentials whose client row is gone are attributed to no one:
  `mcp-oauth:prune-unused-clients` deletes them, and with erasure the refresh
  tokens Passport's purge detached from their access token (the
  `detached:<table>` store).
- Export and erasure match a Passport user key byte for byte on MySQL and
  MariaDB, in utf8mb4 whatever the column's character set, and a grant id no
  longer finds a consent or exchange row that names another owner.
- **Breaking (schema, pre-release):** `oauth_client_metadata.metadata_document_url_sha256`
  becomes `metadata_document_url_digest`, a format-tagged digest
  (`sha256:<hex>`, string(160)); the unused `metadata_document_sha256`,
  `registration_access_token_hash` and `registration_access_token_expires_at`
  columns are dropped (RFC 7592 support will add its own, tagged format).
- The CIMD retry cache key gains a version segment (`mcp-oauth:v1:cimd:…`).
- `docs/public-api.md` lists `retention.schedule` / `MCP_OAUTH_RETENTION_SCHEDULE`,
  marks every contract as implemented by the product, and states that adding
  a method or parameter to one is a breaking change.
- Require PHP 8.4 or later.
- Requires `qiick/laravel-outbound` 0.2.0-beta.5 or later: the client metadata
  fetcher imports its renamed `HostResolverContract` and `UnsafeUrlException`.
- **Breaking:** every public type carries its role suffix: the nine contracts
  end with `Contract` (`ApiKeyDoor` becomes `ApiKeyAuthenticatorContract`), the
  DTOs in `Data\` end with `Data`, and `RevocationReason` moves to
  `Enums\RevocationReasonEnum`. `McpBearerDoorMiddleware` becomes
  `McpBearerAuthenticationMiddleware`, the provider moves to
  `Laravel\McpOAuthServiceProvider`, the commands move to `Console\Commands`
  (`McpOAuthCheckCommand` becomes `CheckMcpOAuthCommand`) and the trait to
  `Models\Concerns`. Routes, payloads, events and Artisan names are unchanged;
  UPGRADING.md maps every name (#99).
- Client registration, consent approval, the refresh-token family revoke and
  the provider are split into named steps. `RegisterClientController` takes
  `McpOAuthServer` through its constructor instead of `app()`. Size limits are
  named, and comments give the reason instead of a private design id; the
  Signaculum-guard error no longer cites one. No behaviour changes (#99).
- Pint now requires a blank line before control-flow statements (#99).

## [1.0.0-beta.2] - 2026-11-28

### Added

- Client ID Metadata Documents can be enabled with `MCP_OAUTH_CIMD_ENABLED`.
  HTTPS URL client identifiers use Outbound's guarded transport and bounded
  cache revalidation. The default remains off.
- Products can register protected resources under the package issuer and
  include approved audience and scope pairs in one grant. Code exchange issues
  a token for one audience. Refresh can select another approved audience and
  rotates the credentials for the selected audience.
- Companion can pre-register a public client with a reserved HTTPS identifier
  and exact HTTPS callbacks. A product can grant access separately to each
  consented installation, bind its consented key thumbprint and record the
  installation identifier in its audit events. An installation grant is revoked
  on first use at or after its absolute deadline, 180 days by default.
- Approval and denial for the shipped Companion client use the existing
  RFC 9207 issuer parameter. Shipped callbacks follow their exact list and
  the instance host policy. Dynamic registration uses the product DCR
  allowlist. `mcp-oauth:check` reports invalid definitions.

### Changed

- Older published configuration inherits newly introduced nested defaults.
  Boot errors name supplied settings with invalid values. Republish any
  older casts around `MCP_OAUTH_ENABLED` and `MCP_OAUTH_LOAD_MIGRATIONS`
  to expose raw overrides to validation.
- `mcp-oauth:check` uses the same Passport key readiness probe as product
  health endpoints.
- Release preparation runs the full source mutation inventory, including
  declaration contracts for configuration limits and Eloquent models.

### Fixed

- An out-of-range numeric setting reports only the configured key and its
  accepted interval. Reversed CIMD cache bounds report both keys.

### Upgrade notes

- Republish beta migration copies and review the consent, client metadata and
  authorization-code exchange tables. Test the beta against a fresh database
  where the existing tables do not yet contain the new columns.
- Outbound is a runtime dependency. This beta accepts `^0.2.0-beta.4 || ^1.0`.
  Allow its beta in the root Composer requirements when using a beta version.
  The release candidate and stable `1.0.0` require Outbound `^1.0`.
- Keep CIMD and Companion off until the application has configured the
  corresponding integration. See [UPGRADING.md](UPGRADING.md) for the
  configuration, Composer discovery and product grant store steps.

## [1.0.0-beta.1] - 2026-11-26

First release: a beta. A later beta may still change the public API and the
migrations (`UPGRADING.md`).

### Changed

- The package schedules its retention commands itself (fleet convention F9)
  while `mcp-oauth.enabled` is on: `mcp-oauth:prune-unused-clients` hourly,
  `mcp-oauth:purge-revoked` and `mcp-oauth:prune-auth-code-exchanges` daily, each
  on one server and never overlapping. `mcp-oauth.retention.schedule`
  (`MCP_OAUTH_RETENTION_SCHEDULE`, default true) turns that off; a value that
  is not a boolean stops the boot. On more than one server the single-server
  lock needs a shared cache store. `mcp-oauth:purge-revoked` reads expired
  consent records and revoked clients in pages of 100; each consent delete
  checks the deadline again, and the output and event count the rows actually
  deleted.
- Every event class ends with `Event` (fleet convention F5): `McpConsentApproved`
  is now `McpConsentApprovedEvent`, and so on; `McpPassportKeysMissing` is
  `McpPassportKeysFoundMissingEvent`. `UPGRADING.md` lists them all.

### Fixed

- `oauth_blocked_redirect_hosts.created_by` is indexed so deleting a user can
  find that user's blocked redirect hosts without scanning the table on
  PostgreSQL and SQLite.
- laravel/mcp's own OAuth routes (`Mcp::oauthRoutes()`) build their discovery
  endpoints and resource from the request Host. With OAuth on, boot now fails
  (or, with `route:cache`, the first routed request, once the cached routes are
  restored) while any of them is mounted (its nested documents, or its unguarded
  `oauth/register`), and `mcp-oauth:check` lists them. `mcp.authorization_server`
  is pinned to the issuer when the product leaves it null.
- DCR answers with `client_id_issued_at` (epoch seconds), which RFC 7591
  §3.2.1 requires, and stores and returns `application_type`, `tos_uri`,
  `policy_uri`, `contacts`, `software_id` and `software_version`. A client that
  sends no `application_type` gets `native` when every redirect URI is
  loopback http or a private-use scheme, `web` otherwise. `tos_uri` and
  `policy_uri` follow the `logo_uri` rules (https, public host); an unknown
  `application_type`, more than ten contacts or an over-long value is a 400
  `invalid_client_metadata`.
- At `/mcp`, a token signed with the server key but without a `scopes` claim,
  or with a null one, is refused as `invalid_token` instead of answering 500.
  A scope that is not exactly `mcp:use` is compared strictly, never cast.
- `AccessTokenAuthenticator::authenticate()` checks the Bearer of the request
  it is given, not the container's current request. Its constructor no longer
  takes the container.
- Every integer config key is a raw env string validated at boot:
  `registrations_global_cap`, `unused_client_retention_hours`,
  `revoked_retention_days` and the `cimd.*` numbers no longer go through
  `(int) env()`, which read `1e3` as 1000 and `abc` as 0. Boot fails closed
  outside 1..the documented maximum (new maxima for unused-client retention
  and CIMD). A PHP int still works; an app that published the config file
  drops the `(int)` casts there to get the stricter check.
- A blocked host with `match_mode = exact` blocks the host only; until now
  it blocked its subdomains too. Any other mode, a typo included, still
  blocks the subdomains.
- The DCR global cap counts `Passport::client()`, the model Passport writes
  to, so a product's `Passport::useClientModel()` no longer bypasses it.
- `McpOAuthServer::acceptsResource()` compares the resource path exactly
  (RFC 8707), so `https://app.example/API/MCP` and
  `https://app.example/api/mcp` are different resources. Scheme and host stay
  case-insensitive, as the MCP spec asks. One trailing slash is ignored, and
  no more than one.
- `mcp_path = '/'` falls back to `mcp` like an empty path, instead of making
  the resource the bare origin, which no request could ever match.
- Boot refuses `cimd.cache_min_seconds` above `cimd.cache_max_seconds`.
- `ClientMetadataUriGuard` starts from `RedirectUriGuard::parseCanonical()`
  (now public) and refuses internal names (single-label, `localhost`,
  `*.local`, `*.internal`), IPv6 literals embedding IPv4 (mapped, translated,
  NAT64, 6to4), non-ASCII hosts, alternative IPv4 spellings, CGNAT,
  benchmarking, IETF-protocol and multicast ranges.
- `RedirectUriGuard` refuses every host whose last label is numeric unless it
  is four decimal octets of 0..255 (WHATWG reads `0177.0.0.1` as octal
  127.0.0.1); the rule no longer depends on glibc vs macOS `inet_pton`.
- `ClientMetadataUriGuard` also refuses Teredo, documentation (`2001:db8::/32`,
  TEST-NET-1/2/3), discard (`100::/64`) and the former 6to4 relay range, plus
  `*.lan` and `home.arpa`. `RedirectUriGuard` refuses the unspecified
  addresses `0.0.0.0` and `::` for every scheme; `parseCanonical()` is
  `@internal` (parsing only, not validation).
- DCR `client_name` fails closed on invalid UTF-8 or a PCRE error, and refuses
  line / paragraph separators, Hangul fillers and names that render as nothing
  (spaces, combining marks or VS16 alone, U+2800); the `name` alias gets the
  same policy.
- `RedirectUriGuard` uses one canonical parse for registration, scheme, hostOf
  and blocklist (refuse fragment, backslash, userinfo); non-loopback `http` is
  refused at registration (RFC 8252); leading-zero IPv4 octets throw a
  glibc-independent message.
- `RedirectUriGuard` refuses hostless `http(s)` redirect URIs (`https:///…`,
  `https:/…`, …) and canonicalises IPv6 / unmaps `::ffff:` so alternate
  spellings hit the same block; non-dotted-decimal IPv4 forms are refused.
- `McpOAuthServer`: a throwing `AdminSwitch` counts as OFF (S11); `isReady`
  requires an absolute `app.url`; `mcp_path` trailing slashes normalised.
- `ClientThrottleKey` excludes `::/127` from IPv4-compatible unmapping and
  unmaps `::ffff:0:a.b.c.d` plus `64:ff9b:1::/48`.

### Added

- `POST mcp-oauth-clients/prune-unused` (design §5.2): an admin runs the
  unused-client prune now. Switching OAuth on is now also refused while
  APP_URL has a path, and until every advertised URL (authorize, approve,
  deny, token, register, revoke when advertised, both metadata documents,
  the nested protected resource URL of the WWW-Authenticate challenge)
  selects the package's controller when requested at the issuer, host
  included; `mcp-oauth:check` reports the same problems.
- The package writes its audit entries through `AuditLogger` (design §3.1,
  §4.3, §8.2, S78), ids and hosts only: `oauth_consent_approved` and
  `oauth_consent_denied` (client and redirect host), `mcp_oauth_enabled` and
  `mcp_oauth_disabled`, `oauth_client_blocked`, `oauth_redirect_host_blocked`
  (in the short transaction with the block row), `oauth_redirect_host_unblocked`
  and `oauth_grant_revoked` (Connected apps, and an RFC 7009 refresh-token
  revoke, with the approval's redirect host). Each entry is recorded inside
  the transaction of its change, before the change's event: a throwing sink
  rolls the change back and leaves a clean retry. `docs/audit.md` maps the
  entries onto the 1.5 activity log (`oauth_authorized`, `oauth_revoked`).
  Until the product binds its sink a no-op logger takes them;
  `FakeAuditLogger` records them in tests.
- The remaining contract additions of the standards review (M9), each with a
  default so existing code keeps working: `ClientInfo` carries what the client
  registered (`registrationSource`, the four URIs, `contacts`, software id and
  version, `metadataDocumentUrl`, `nameIsSelfAsserted`); `ConsentDecision`
  carries `resource`, `consentVersion` (from the new
  `ConsentOptions::$consentVersion`) and `locale`, all written to the consent
  record; `GrantRecord` carries `revokedAt`, `revocationReason` and
  `metadata`; `ConsentPage` and the Inertia props carry an `advanced` section;
  `McpConsentApprovedEvent` carries `resource`; and `RevocationReason::Security`.
  The consent version, locale and resource recorded for an approval or a
  denial are those of the rendered page; an approval after the consent
  version changed answers 409. The Advanced section shows the resource and
  the callback the approval returns to. An internal
  `ClientMetadataDocumentFetcher` prepares CIMD (not bound while CIMD is
  off). DCR writes the MCP `spec_revision` on each client row (M8).
- `McpOAuthEraser` implements fleet personal data erasure. It removes MCP
  credentials, unlinks blocked-host attribution, and anonymises consent
  evidence until its retention deadline. Dry runs and post-commit events share
  the counts-only report.
- `SwitchMcpOAuthAction` (design §4.3): the product's settings page switches
  OAuth on or off through it. Switching on is refused with
  `McpOAuthCannotBeEnabledException` (the reason to show) while the Passport
  keys are missing or not one matching RSA pair of at least 2048 bits (what
  the RS256 signer needs), APP_URL is not a valid issuer (http(s), a host, a
  port from 1 to 65535 if any, no userinfo, query or fragment) or a foreign
  `passport.*` route exists; either way the product's store is written through
  a callback and `McpOAuthEnabledEvent` / `McpOAuthDisabledEvent` is dispatched with the
  actor. Every write of the switch store must go through it.
- The consent page's `client` carries `isRedirectLoopback` (S3): the callback
  this request returns to is loopback http, so the page can warn that the code
  goes to a program on the user's computer. `ClientInfo` gains the same flag,
  and `RedirectUriGuard::isLoopbackRedirectUri()`,
  `McpOAuthServer::hasAbsoluteIssuer()` (now a parsed check, which `isReady()`
  also uses) and `McpOAuthServer::hasUsablePassportKeyPair()` are public.
- Connected apps (design §5.2): `McpOAuthSettingsRoutes::register()` serves
  the signed-in user's active grants and revokes one with
  `RevokeConnectedAppAction` (grant with `RevocationReason::User`, then its
  tokens; `McpGrantRevokedEvent`). Up while OAuth is off.
- `McpOAuthServer` exposes the discovery contract (standards review M9):
  `specRevision()` (the `spec_revision` config, a `YYYY-MM-DD` date, failing
  closed otherwise), `authorizationServerMetadata()` and
  `protectedResourceMetadata()` (the RFC 8414 and RFC 9728 documents the
  well-known routes now serve unchanged), `revocationEndpointUrl()` and
  `supportsClientIdMetadataDocuments()` (false until the CIMD fetcher lands,
  whatever `cimd.enabled` says).
- `revocation_enabled` config (`MCP_OAUTH_REVOCATION_ENABLED`, default true),
  a boolean read like `FILTER_VALIDATE_BOOLEAN` (`true`, `1`, `on`, `yes`):
  any other value leaves `POST oauth/revoke` unregistered and drops
  `revocation_endpoint` from the metadata.
- `oauth_auth_code_exchanges` carries `metadata` (json, null) and
  `schema_version` (default 1) like every package table (M7); it keeps the
  code id as its key, the one documented exception to UUID ids. Pre-1.0 the
  `create_` migration changed: run `migrate:fresh` on a local database.
- Admin backend for MCP clients and redirect hosts (design §5.2, §8.2):
  `BlockClientAction`, `BulkBlockClientsAction` (1–100 distinct ids),
  `BlockRedirectHostAction` (UTS #46 to ASCII, exact or with subdomains,
  chunked by `host_block_chunk_size`) and `UnblockRedirectHostAction`, with
  their events, behind `McpOAuthAdminRoutes::register($permissionMiddleware)`.
  Only clients the package registered are listed or blocked.
- Authorization endpoint and consent (design §8.3): `GET|POST|DELETE
  oauth/authorize` (`passport.authorizations.*`) inside the off-gate (404
  identical to a missing route, HTML 503 for a browser when keys are missing),
  with `web`, `throttle:mcp-oauth-authorize` and `frame-ancestors 'none'` /
  `X-Frame-Options: DENY`; approve and deny also need `auth` and `verified`,
  and CSRF comes from `web`. `ValidateAuthorizationRequestMiddleware` requires
  `response_type=code`, PKCE `S256` with a challenge, the exact `resource`, an
  active unblocked client and a `redirect_uri` exactly equal to a registered
  one under `RedirectUriGuard` (the port counts on loopback too); every refusal
  is a JSON 400, never a redirect (RFC 6749 §4.1.2.1). Foreign wire scopes are
  dropped. Consent is asked every time. Approve and deny need the pending
  request of the signed-in user and its `auth_token` (else 403) and write one
  `oauth_consent_records` row each (`denied` kept 90 days); approve judges the
  posted scopes, role, resources and organisation against
  `ConsentProvider::options()`, then `validate()`, replaces the grant, revokes
  the earlier codes and tokens of that client and user, and dispatches
  `McpConsentApprovedEvent`; deny dispatches `McpConsentDeniedEvent`. Every redirect to
  the client carries `state` and `iss` (RFC 9207); an Inertia visit leaves
  with `X-Inertia-Location`. `ConsentOptions::$organisations` (instituta: the
  user picks one when they have several). Default `InertiaConsentView` renders
  `oauth/authorize` when Inertia is installed; props and form fields are in
  `docs/consent-page.md`. `FakeConsentProvider`, and `FakeGrantStore::replace()`.
- Token endpoint (design §5.2 item 6, §8.4): `POST oauth/token`
  (`passport.token`) inside the off-gate, stateless, with
  `throttle:mcp-oauth-token` and `ValidateTokenRequestMiddleware`: only the
  `authorization_code` (PKCE `S256`) and `refresh_token` grants, even when
  Passport enables another one; the exact `resource` on both; a client named
  in the body or in HTTP Basic must be a UUID with no blocked redirect host.
  Every refusal is one fixed RFC 6749 §5.2 body per error code with no `hint`;
  league's code, client and redirect mismatches answer `invalid_grant`.
  `AccessTokenCreated` binds each new token to `GrantStore::activeFor()`
  (`bindingKey()` in `grant_binding_column`, `audience` = the MCP resource) or
  revokes it at once when no grant is active (S54).
- One-shot authorization codes (RFC 9700 §4.5): `OneShotAuthCodeRepository`
  consumes a code with an atomic update the first time league asks about it,
  so a failed exchange (wrong verifier, redirect URI or client) burns it and
  only one of two parallel exchanges wins. A code presented again, before or
  after it expired, revokes the grant it was consumed under and every token
  bound to it (RFC 6749 §4.1.2), never a newer consent's; new package table
  `oauth_auth_code_exchanges` records that grant. The grant is revoked before
  its tokens, an already revoked grant is left as it is, and the token of a
  code exchange is bound to the grant its code was consumed under.
- Only MCP clients reach `oauth/authorize` and `oauth/token`: a Passport
  client with no `oauth_client_metadata` row is refused as `invalid_client`,
  so every token minted there is bound. **Upgrade:** clients registered via
  DCR before this version have no row and are refused; they must register
  again (or the product backfills a `registration_source = dcr` row for them).
  DCR writes the client and its row in one transaction;
  `oauth_client_metadata` and `oauth_auth_code_exchanges` live on
  `passport.connection`, like Passport's tables. With `mcp-oauth.enabled` off,
  Passport keeps its own auth-code and refresh-token repositories and needs no
  `GrantStore`.
- Only tokens of MCP clients are bound, and only while `mcp-oauth.enabled` is
  on. An MCP client is one with an `oauth_client_metadata` row, which DCR now
  writes (`registration_source = dcr`, `token_endpoint_auth_method = none`,
  `client_id_issued_at`, and the `logo_uri` / `client_uri` it echoes, https
  only); the
  product's own Passport clients and their `createToken()` tokens are left
  alone. A token is bound first and its grant read again, so a concurrent
  replay of its code always ends with the token revoked. While OAuth is on,
  the AuthorizationServer keeps only the MCP grants (password, implicit and
  client credentials are removed even if Passport enables them); off, the
  product's Passport grants stay.
  The token endpoint refuses HTTP Basic and body credentials together
  (RFC 6749 §2.3), challenges in the scheme the client used, and the
  per-client throttle keys on the body (query for authorize) or Basic id,
  lower-cased.
- Token revocation (RFC 7009): `POST oauth/revoke` (`mcp.oauth.revoke`) inside
  the off-gate, stateless, `throttle:mcp-oauth-revoke`; client authentication
  as at the token endpoint (registered clients only, never Basic and body
  together, a confidential client's secret checked). A refresh token revokes
  its family and the grant (new `RevocationReason::Client`); an access token
  revokes itself and the refresh tokens issued with it, not the grant. The
  refresh tokens are deleted, so a later presentation is refused as unknown and
  never read as reuse. A dead refresh token is judged as `oauth/token` judges
  it: expired or unknown changes nothing; a rotated one is reuse (family and
  grant revoked under `RevocationReason::Reuse`). The body must be
  form-encoded. Always 200 for unknown, forged, dead or foreign tokens.
  New event `McpTokenRevokedEvent`.
- Discovery (RFC 8414, RFC 9728): `/.well-known/oauth-authorization-server`
  and `/.well-known/oauth-protected-resource`, each at the root and the MCP
  path only, built from `APP_URL`, 404 with OAuth off. The `/mcp` 401 challenge
  of laravel/mcp is left as if the package were absent (no `resource_metadata`
  pointing at a document that may be off). They replace
  `Mcp::oauthRoutes()`, which a product must not call.
- Retention (standards review M5): `mcp-oauth:purge-revoked {--dry-run}`
  deletes, 90 days (`revoked_retention_days`) after revocation and never
  sooner, the clients the package registered (with their codes and tokens),
  the product's grants through the new `GrantStore::purgeRevokedBefore()`,
  and consent records past `retention_until` (an approval whose grant is no
  longer active gets its clock started); event `McpRevokedRecordsPurgedEvent`.
  `mcp-oauth:prune-unused-clients {--dry-run}` deletes DCR clients nobody
  authorised within 24 hours, in chunks, never a client in retention or a
  product's own Passport client; event `McpUnusedClientsPrunedEvent`. A client a
  user once approved is never pruned: `oauth_client_metadata` gains
  `first_authorized_at`, set at the first approval and kept after the grant is
  purged (the `create_` migration changed: run `migrate:fresh` locally).
  `mcp-oauth:check` reports the gate, issuer, resource, key source and
  foreign Passport routes, and exits 1 when OAuth is on but not ready.
- `mcp-oauth:prune-auth-code-exchanges {--dry-run}` deletes the
  `oauth_auth_code_exchanges` rows whose grant is revoked or gone.
- The `/mcp` Bearer door (design §5.3, §8.5): `McpBearerDoorMiddleware`
  selects the product's `ApiKeyDoor` or the package's `AccessTokenAuthenticator`
  (`@api`), which re-checks on every call the token, its audience, the client
  (registered, not revoked, no blocked host), the bound active grant, the wire
  scope `mcp:use` and the product's `GrantAuthorizer`; refusals are RFC 6750
  `invalid_token` (expired, revoked or not valid) or the product's
  `insufficient_scope`. A per-address failure brake answers 429 before the
  credential is read. `McpChallengeMiddleware` replaces laravel/mcp's
  `AddWwwAuthenticateHeader`: OAuth off, the plain challenge as before; on,
  `resource_metadata` from `APP_URL` and `scope="mcp:use"` when no credential
  was sent. With OAuth on, boot also requires `GrantAuthorizer`, `ApiKeyDoor`
  and `McpCredentialBinder`. Test doubles: `FakeApiKeyDoor`,
  `FakeMcpCredentialBinder`, `FakeGrantAuthorizer`.
- Fail-closed boot (S81): with `mcp-oauth.enabled` on, boot throws
  `InvalidMcpOAuthConfigException` naming a missing `ConsentView`,
  `ConsentProvider` or `GrantStore` binding.

- `mcp_auth_failures_per_minute` kept as a raw env string and validated with
  `BoundedPositiveInt` at boot (same digit-only fail-closed path as TTLs /
  rate caps). Route `throttle:mcp-oauth-*` middleware is documented as a
  follow-up when authorize / token / register / revoke routes land.
- `FamilyRevokingRefreshTokenRepository` (design §8.4 / S56 / S57 / S59): atomic
  `UPDATE … WHERE revoked = false` under `lockForUpdate`; CAS miss or a
  concurrently revoked bound grant throws `invalid_grant` so League cannot
  issue after family revoke; parallel League-order race on the default DB
  (MySQL / PostgreSQL / SQLite WAL) asserts the loser persists no tokens;
  enrolled in `mutate-per-class.sh` (MSI ≥95); `FakeGrantStore` for Testbench.
- Opaque `invalid_grant` hints on refresh refusal (same League wording for
  reuse and concurrent family revoke); path details only in logs / audit
  events. Method-level `@pest-mutate-ignore` removed from the repository.

- Passport boot (design §5.6): `Passport::ignoreRoutes()` and device grant off
  in `register()` (S4 / S19); access, refresh and auth-code TTLs from raw
  `mcp-oauth.*_ttl_*` env strings in `boot()`, fail-closed on non-digit /
  signed / float / scientific / out-of-range values with documented maxima
  (access ≤1440 min, refresh ≤365 d, auth code ≤10 min).
- Passport scopes (design §5.6): `tokensCan` from `McpOAuthServer::scopeDescriptions()`
  and `defaultScopes([mcp:use])`; ClientCredentialsGrant disabled so Passport’s
  hard-coded `*` scope cannot be issued for MCP.
- `McpBearerTokenResponse` (S21): token endpoint JSON includes `scope` via
  `Passport::useAuthorizationServerResponseType`.
- Rate limiters `mcp-oauth-{register,authorize,token,revoke}` (design §5.6):
  per-IP via `ClientThrottleKey`, per-client when `client_id` / Basic auth is
  present (DCR is IP-only), 429 with `Retry-After`, fail-closed caps ≤10000/min.

- Package migrations loaded via `loadMigrationsFrom` when
  `mcp-oauth.migrations.load` is true (default; publish tag
  `mcp-oauth-migrations` kept for customise — set `load=false` after
  publishing or tables are created twice): `oauth_client_metadata` (M3:
  RFC 7591/7592 fields, CIMD cache, PAR/DPoP flags),
  `oauth_blocked_redirect_hosts` (M6: `public_id`, `match_mode`, expiry;
  `created_by` FK uses `mcp-oauth.user_model`), and `oauth_consent_records`
  (S4; Eloquent refuses update/delete). Models use explicit `$fillable` and
  mint UUID v7. CIMD runtime config defaults off. Reference schema and
  four-engine schema tests name each MUST item. JSON / `software_statement`
  size caps land in the DCR PR.

- Core runtime services: `McpOAuthServer` (three gates, Passport key usability
  including half-set env and world-readable files), `RedirectUriGuard` (League
  Uri, ASCII hosts, scheme allowlist, host block, externa bypass dataset),
  `ClientThrottleKey`, `McpOAuthReadiness`, and `MissingPassportKeysException`.
  Per-class mutation ≥95% enrolled for `McpOAuthServer` and `RedirectUriGuard`
  (with `ClientThrottleKey` and `McpOAuthReadiness`). Architecture test forbids
  `parse_url` in `src/`.

- Design §3 / §5.5 public contracts (`AdminSwitch`, `GrantStore`, …), data
  objects (`GrantRecord`, `AuthorizationDecision`, …), `RevocationReason`, and
  immutable audit events. Ids on the wire stay UUID strings (S80).

- Package scaffold: auto-discovered `McpOAuthServiceProvider`, publishable
  `config/mcp-oauth.php` (tag `mcp-oauth-config`), Pest + Testbench, Pint,
  PHPStan level max, qiick standards pack pinned to app-ui `v0.12.0`
  (`f613af9febfce3b6d7f7f41785e9845a610080c7`), CI matrix (PHP 8.3/8.4/8.5 ×
  Laravel 12/13 × lowest/stable) with `composer validate --strict`,
  `composer audit`, SHA-pinned Actions, PostgreSQL/MySQL/MariaDB/SQLite job
  shape, real-HTTP and no-dev boot cells, and README header banners.

### Documentation

- Dependency register `docs/dependencies.md`: one row per runtime
  `composer.json` `require` entry with constraint rationale, usage,
  maintainer, license, known risk and an in-package exit plan.

[Unreleased]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.15...develop
[1.0.0-rc.15]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.14...v1.0.0-rc.15
[1.0.0-rc.14]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.13...v1.0.0-rc.14
[1.0.0-rc.13]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.12...v1.0.0-rc.13
[1.0.0-rc.12]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.11...v1.0.0-rc.12
[1.0.0-rc.11]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.10...v1.0.0-rc.11
[1.0.0-rc.10]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.9...v1.0.0-rc.10
[1.0.0-rc.9]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.8...v1.0.0-rc.9
[1.0.0-rc.8]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.7...v1.0.0-rc.8
[1.0.0-rc.7]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.6...v1.0.0-rc.7
[1.0.0-rc.6]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.5...v1.0.0-rc.6
[1.0.0-rc.5]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.4...v1.0.0-rc.5
[1.0.0-rc.4]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.3...v1.0.0-rc.4
[1.0.0-rc.3]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.2...v1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-rc.1...v1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-beta.2...v1.0.0-rc.1
[1.0.0-beta.2]: https://github.com/qiick-io/laravel-mcp-oauth/compare/v1.0.0-beta.1...v1.0.0-beta.2
[1.0.0-beta.1]: https://github.com/qiick-io/laravel-mcp-oauth/releases/tag/v1.0.0-beta.1
