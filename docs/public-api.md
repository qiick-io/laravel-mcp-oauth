# Public API

Everything listed here is the public API: it changes only as the deprecation
policy below allows. Everything else in `src/` is marked `@internal` and may
change in any release. `tests/Arch/PublicApiTest.php` fails when a class is
neither `@api` nor `@internal`, or when an `@api` class is missing from this page.

## Classes, interfaces and enums

Public means the class name and its public methods, except a method marked
`@internal`; for enums the case names and backing values (backing values are
wire values). Constructors are public for the data objects (`Data`), events,
exceptions and the `Testing` fakes, which products build; the services and
guards are resolved from the container, so their constructors are not. The
commands are public by name and signature (below), not as PHP classes.

### `Qiick\McpOAuth`

- `AccessTokenAuthenticator` (class)
- `ClientThrottleKey` (class)
- `McpOAuthAdminRoutes` (class)
- `McpOAuthReadiness` (class)
- `McpOAuthRoutes` (class)
- `McpOAuthServer` (class)
- `McpOAuthSettingsRoutes` (class)
- `RedirectUriGuard` (class)
- `RetiredEnvironmentGuard` (class)

### `Qiick\McpOAuth\Actions`

- `ReassignClientOrganisationAction` (class)
- `RetireGrantBindingAction` (class)
- `RevokeConnectedAppAction` (class)
- `RevokeUserOAuthGrantsAction` (class)
- `SwitchMcpOAuthAction` (class)

### `Qiick\McpOAuth\Contracts`

Products can implement these contracts. `AdminSwitchContract` is the
instance admin setting. It returns the stored choice or the product's default
when unset. Products that ship OAuth enabled use a default of `true`. An
unreadable setting returns `false`, and an unbound switch keeps OAuth off.
The package resolves the binding on every read.
`AuditLoggerContract`, `ClientMetadataDocumentFetcherContract` and
`ConsentViewContract` have package defaults the product may replace.
`ClientMetadataDocumentSwitchContract` reads the product's instance setting
and is required to serve fetched clients. `CompanionSwitchContract` and
`RevocationSwitchContract` read the product's instance settings for Companion
clients and RFC 7009 revocation; unbound, the package uses the config defaults
`companion.enabled` (off) and `revocation_enabled` (on). See the deprecation
policy for how the contracts may change.

- `AccountGrantStoreContract` (interface)
- `AdminGrantOversightContract` (interface)
- `AdminSwitchContract` (interface)
- `ApiKeyAuthenticatorContract` (interface)
- `AuditLoggerContract` (interface)
- `BatchGrantLookupContract` (interface)
- `ClientMetadataDocumentFetcherContract` (interface)
- `ClientMetadataDocumentSwitchContract` (interface)
- `CompanionSwitchContract` (interface)
- `ConsentProviderContract` (interface)
- `ConsentStepUpContract` (interface)
- `ConsentViewContract` (interface)
- `GrantAuthorizerContract` (interface)
- `GrantCeilingContract` (interface)
- `GrantStoreContract` (interface)
- `InstallationGrantStoreContract` (interface)
- `RevocationSwitchContract` (interface)
- `RevokedGrantHistoryContract` (interface)
- `McpCredentialBinderContract` (interface)

Products can implement `BatchGrantLookupContract` on their existing
`GrantStoreContract` binding to read grants in bulk during consent retention.
`findMany()` receives a page of at most 1,000 distinct public grant IDs and
returns fresh records from the primary, keyed by requested ID. Include active
and revoked grants and omit missing grants. The sweep confirms each batch miss
with `find()`. A store using the original contract receives one `find()` call
per distinct grant.

### `Qiick\McpOAuth\Data`

- `AdminGrantFiltersData` (class)
- `AdminGrantOverviewData` (class)
- `AuthorizationDecisionData` (class)
- `ClientInfoData` (class)
- `ClientMetadataDocumentData` (class)
- `CompanionClientDefinitionData` (class)
- `ConsentDecisionData` (class)
- `ConsentOptionData` (class)
- `ConsentOptionsData` (class)
- `ConsentPageData` (class)
- `GrantBindingData` (class)
- `GrantInstallationData` (class)
- `GrantOperationData` (class)
- `GrantRecordData` (class)
- `GrantReplacementData` (class)
- `ProtectedResourceDefinitionData` (class)

### `Qiick\McpOAuth\Enums`

- `ClientMetadataFetchStatusEnum` (enum)
- `RevocationReasonEnum` (enum)

### `Qiick\McpOAuth\Erasure`

- `ErasureReport` (class)
- `McpOAuthEraser` (class)

### `Qiick\McpOAuth\Events`

- `McpClientBlockedEvent` (class)
- `McpClientOrganisationReassignedEvent` (class)
- `McpClientRegisteredEvent` (class)
- `McpConsentApprovedEvent` (class)
- `McpConsentDeniedEvent` (class)
- `McpGrantRevokedEvent` (class)
- `McpOAuthDisabledEvent` (class)
- `McpOAuthEnabledEvent` (class)
- `McpPassportKeysFoundMissingEvent` (class)
- `McpRedirectHostBlockedEvent` (class)
- `McpRedirectHostUnblockedEvent` (class)
- `McpRefreshTokenReusedEvent` (class)
- `McpRevokedRecordsPurgedEvent` (class)
- `McpTokenRevokedEvent` (class)
- `McpUnusedClientsPrunedEvent` (class)
- `SubjectErasedEvent` (class)

### `Qiick\McpOAuth\Export`

- `McpOAuthExporter` (class)

### `Qiick\McpOAuth\Exceptions`

- `AccountGrantRevocationException` (class)

- `AmbiguousSubjectAttributionException` (class)
- `InvalidMcpOAuthConfigException` (class)
- `McpOAuthCannotBeEnabledException` (class)
- `MissingPassportKeysException` (class)

### `Qiick\McpOAuth\Http\Middleware`

- `McpBearerAuthenticationMiddleware` (class)
- `McpChallengeMiddleware` (class)

### `Qiick\McpOAuth\Laravel`

- `McpOAuthServiceProvider` (class)

### `Qiick\McpOAuth\Listeners`

- `RecordRefreshTokenReuseListener` (class)

### `Qiick\McpOAuth\Services`

- `ConnectedAppsService` (class)
- `ConsentPreviewService` (class)

### `Qiick\McpOAuth\Testing`

- `FakeAdminSwitch` (class)
- `FakeClientMetadataDocumentSwitch` (class)
- `FakeApiKeyAuthenticator` (class)
- `FakeAuditLogger` (class)
- `FakeConsentProvider` (class)
- `FakeGrantAuthorizer` (class)
- `FakeGrantCeiling` (class)
- `FakeGrantStore` (class)
- `FakeMcpCredentialBinder` (class)

## Connected apps pages of your own

`McpOAuthSettingsRoutes` serves the JSON endpoints. A product that renders its
own page resolves these two classes from the container instead:

- `ConnectedAppsService::forUser($user)` lists the user's active grants and
  `historyForUser($user)` those revoked in the last 30 days, or null when the
  grant store does not implement `RevokedGrantHistoryContract`.
  `activeGrantOf($user, $grantId)` returns the user's own active grant or null:
  answer 404 on null.
- `ConnectedAppsService::pendingRevocationGrantIds(array $grantIds): array`
  returns the subset of the supplied `list<string>` with unfinished revocations,
  including operations whose claim has expired. Pass only IDs from the page
  already scoped to the viewer's permissions. The result is a `list<string>`
  of distinct IDs in unspecified order. `pendingRevocationsOf($grantIds)`
  provides the same lookup.
- `RevokeConnectedAppAction::execute($grant, $user)` revokes the user's own
  grant and throws `AuthorizationException` for another user's. `revokeAfterAccountSecurityChange($grant, $reason)` does it without a
  user, for a password or two-factor change or a retry job. Both return false
  while another request holds the revocation: the credentials are already
  disabled and `mcp-oauth:complete-revocations` finishes it.

`PendingRevocationsService`, its table and the other Connected apps classes
stay internal.

### Testing blocking and revocation

- Block a client through `mcp-oauth.admin.block` (`POST /mcp-oauth-clients/{clientId}/block`)
  as a user with the product's instance-wide client administration permission.
- Revoke an owned grant through `mcp-oauth.connected-apps.destroy`
  (`DELETE /settings/connected-apps/{grantId}`) as the grant owner. For
  organisation grant administration, use `mcp-oauth.admin.grants.destroy`
  with the product's permission and step-up confirmation.
- Observe unfinished revocation through `pendingRevocationGrantIds()` and run
  `mcp-oauth:complete-revocations` to complete expired operations in recovery
  tests. Tests that need exact claim or lock timing can use a package-owned
  fixture. Keep storage assertions in the package tests.
- Apply browser-test OAuth configuration before booting the application that
  handles the request. When a scenario needs a different boot-time configuration,
  start a fresh test application and exercise the registered routes.

## Additional protected resources

Register each `ProtectedResourceDefinitionData` with
`McpOAuthServer::registerResource()` before `McpOAuthRoutes::register()` or
the first resolution of Passport's authorization server. Each definition has
an exact path under the issuer, one distinct wire scope and server-assigned client
classes. The matching nested RFC 9728 route serves its metadata.

An indicator compares scheme and host case-insensitively, permits one trailing
slash and preserves path case. Responses and grant records use the canonical
registered identifier.

Products that enable an additional resource persist
`ConsentDecisionData::resourceScopes` unchanged and return it in
`GrantRecordData::resourceScopes` on all reads. Legacy MCP-only grants may
return an empty map. At the product endpoint, pass the registered identifier
and the server-selected operation to `AccessTokenAuthenticator::authenticate()`.

## Server metadata builders

`McpOAuthServer::authorizationServerMetadata()` and
`McpOAuthServer::protectedResourceMetadata()` build the discovery documents
served by the package controllers. Their issuer comes from the configured
`APP_URL`. OAuth requires an HTTPS origin. HTTP is allowed only for `localhost`,
`127.0.0.1` and `[::1]`. The protected-resource builder accepts a registered identifier and
defaults to the MCP resource.

`specRevision()` returns the configured MCP revision stamped on new client
registrations. The value must be a valid calendar date in `YYYY-MM-DD` format.
An invalid value raises `InvalidMcpOAuthConfigException` during application
boot. `revocationEndpointUrl()` returns the RFC 7009 endpoint while
enabled and null otherwise. `supportsClientIdMetadataDocuments()` reports
whether live CIMD discovery is available. It requires a fetcher, a
`ClientMetadataDocumentSwitchContract` that enables the feature at runtime,
and a product declaration that consent renders the metadata document host.
A failed prerequisite or settings read suspends fetched clients. The
`mcp-oauth:check` command reports the reason.

## Access ceilings

OAuth requires integer user identifiers and the default database connection
for the package, Passport and Laravel Access. The package reads this Access
schema from Access 1.x on the primary:

- `principals` uses `id`, `type`, `user_id`, `organisation_id`,
  `owner_principal_id`, `deactivated_at` and `expires_at`.
- `resource_grants` uses `principal_id`, `subject_kind`, `organisation_id`,
  `effect`, `revoked_at`, `starts_at` and `expires_at`.

Organisations are selected and compared by their immutable UUID. Run
`mcp-oauth:check` to verify the Access columns, the Passport connection and
the Eloquent session user key type before deploying.

Bind `GrantCeilingContract` to a product adapter that creates a dedicated
ceiling principal and grants through Laravel Access when consent is approved.
Implement `isCeilingForDecision()` by reading the persisted Access grants on
the primary in the same approval transaction. Compare the effective terms with
the approved scopes, role, resource selection and audience scope pairs. Return
false for a different profile or any unapproved privilege. The package checks
the organisation, human owner and liveness and rolls back approval when the
stored profile differs. Only explicit owner-approved or protected issuance can
create the reserved `access.owner-equivalent` profile.

`AccessTokenAuthenticator` passes the verified `GrantRecordData::binding` to
`GrantAuthorizerContract` and the MCP credential binder. The authorizer receives
`GrantOperationData` with the verified audience, wire scope and operation selected
by the product. A null operation means the MCP transport is admitting a request
before tool dispatch. Each tool must authorize its concrete operation against
the verified grant before touching protected data. Build the
`PerimeterActorData` with the binding's `principalId`, `organisationId`,
and `ceilingPrincipalId`, and set `isCredential` and `isDelegated` to true.
Supply the actor's current verified guard and audiences from the product.
Use this local witness with the Access actor:

```php
new ResourceCredentialWitnessData(
    table: GrantBindingData::TABLE,
    credentialId: $binding->grantId,
    version: $binding->ceilingVersion,
    idColumn: 'grant_id',
    organisationColumn: $binding->organisationId === null ? null : 'organisation_id',
);
```

Access intersects the live actor relation with the ceiling relation inside the
protected query. The witness ties that query to the same durable binding
verified at the HTTP boundary. Use the same primary connection for Passport,
the grant store, and Access. A product-initiated revocation calls
`RetireGrantBindingAction::execute($grantId)` before updating the product grant in
the same transaction. Use that action in the transaction that edits a bound
Access ceiling. It advances the witness version once, clears the principal
references and retires the grant binding. Fresh consent gets a new grant UUID
and ceiling profile. [Laravel Access credential contract](https://github.com/qiick-io/laravel-access/blob/develop/docs/resource-grants.md#live-subjects-tenant-boundary-and-credentials)

Products authorize and then call
`ReassignClientOrganisationAction::execute($clientId, $organisationId, actor: $actor)` to
change a client's owner. Pass null for a global client. The ownership audit
record identifies the actor when supplied. The action retires
all prior grant bindings and revokes their product grants, authorization codes,
access tokens and refresh tokens in the ownership transaction. The grant store
and Passport models must use the same primary connection. A retry for the same
owner preserves approvals issued since the transfer. Model updates to ownership
require the action. The optional database trigger also rejects direct SQL updates
while an unretired binding exists.

In product tests, bind `FakeGrantCeiling` with a ceiling principal seeded by your
Access fixtures. It records the approved decision and lets you set the verified
organisation used for denials.

Install order: `oauth_grant_bindings` carries `principal_id` and `ceiling_principal_id` foreign keys to laravel-access's `principals.id`. Install and migrate laravel-access (its `principals` and `resource_grants` tables) before the mcp-oauth binding migration; the binding migration constrains `principals` and fails without it. Passport's own columns are never altered.

OAuth events identify users and actors with a lowercase hexadecimal HMAC-SHA256
pseudonym under the instance's `APP_KEY`. `userIdentifier` and
`actorIdentifier` match the user's JWT `sub` and change when the application
key changes. A system action without a user has a null actor. `clientId`
identifies the Passport client and `grantId` identifies the public product
grant. Audit adapters that receive an authenticated user still receive its model.

Use `McpOAuthServer::userPseudonym($user->getAuthIdentifier())` to derive the
same pseudonym from a known Passport user key. It accepts a string or integer
and uses the instance's current application key.

Products without laravel-access principals cannot adopt the grant binding or ceiling feature: both `oauth_grant_bindings` foreign keys reference `principals.id`.

## Companion installation grants

Register a first-party Companion identity during product boot using
`McpOAuthServer::registerCompanionClient(CompanionClientDefinitionData)`.
The server reserves its exact CIMD identifier for the shipped name,
operator and claimed HTTPS callbacks. The constructor rejects invalid shipped
metadata. Its exact callback list is subject to the instance host blocklist.
The pinned client is public and uses authorization code with PKCE and
refresh. Turning off `companion.enabled` refuses authorize, token and bearer
requests for the identity. The shipped definition remains reserved.

An enrolled per-install client sends its random `install_id` as a UUIDv4 and
`companion_jkt` as the 43-character base64url SHA-256 JWK thumbprint. The
package normalizes the UUID to lowercase and prefixes the stored thumbprint
with `sha256:`. After consent,
`ConsentDecisionData::installation` includes the organisation chosen by the user.

Products opt in by binding an `InstallationGrantStoreContract` as their
`GrantStoreContract`. Its replacement method atomically re-consents the exact
client, user, organisation and installation tuple. The new grant carries
the same installation and the consent time. Return the prior grant when
present so the package can retire its credentials. Ordinary clients keep
the existing `GrantStoreContract::replace()` contract.

After the absolute grant deadline, the first attempted bearer or refresh use
revokes the installation grant and its credentials with `RevocationReasonEnum::Expired`.
Return that stored reason on reads of revoked installation grants.

## Retired environment switches

`MCP_OAUTH_ENABLED`, `MCP_OAUTH_CIMD_ENABLED` and
`MCP_OAUTH_MIGRATIONS_CLIENT_ORGANISATION_TRIGGER` are refused at boot. Ordinary
HTTP, queue, scheduler and token-issuing Artisan processes throw. Build and
maintenance commands listed by `RetiredEnvironmentGuard` continue with a
stderr warning on the PHP CLI and PHP debugger. The package checks both the
environment and the recorded switch names in cached configuration before
booting or enabling OAuth, including when a product binds `mcp_enabled` at
runtime. Clear and rebuild the cache after removing the switches. Products
register extra allow-listed commands with `RetiredEnvironmentGuard::allowCommands(...)` from
`beforeBootstrapping(RegisterProviders::class)`. Fleet `<app>:upgrade`
commands are allow-listed by the `:upgrade` suffix.

## Config keys and environment variables

Client-specific limiters on authorize, token and revoke are scoped to one
caller address. DCR has separate per-minute and daily address quotas. Fresh
CIMD registrations use the same configured daily maximum in a separate
address quota. The default is 120 attempts per day for each registration path.
A caller that exhausts this quota receives HTTP 429 with `Retry-After`,
`RateLimit-Policy: "mcp-oauth-cimd-registration";q=<quota>;w=86400` and
`RateLimit: "mcp-oauth-cimd-registration";a=0;w=<Retry-After>`
(draft-ietf-httpapi-ratelimit-headers-12). The `/mcp` failure brake answers
its 429 the same way, with the policy `"mcp-auth-failures"` and `w=60`.

Every key of `config/mcp-oauth.php` (published with the `mcp-oauth-config` tag),
with the variable that sets it where there is one:

Older published copies inherit missing keys, including inside nested sections.
A present invalid value stops boot with an error naming the key.

| Key | Variable |
| --- | --- |
| `mcp_enabled` | none: the product's own MCP flag |
| `mcp_path` | none |
| `bind_consent_to_browser` | none (boolean, defaults to true) |
| `access_token_ttl_minutes` | `MCP_OAUTH_ACCESS_TOKEN_TTL_MINUTES` |
| `refresh_token_ttl_days` | `MCP_OAUTH_REFRESH_TOKEN_TTL_DAYS` |
| `auth_code_ttl_minutes` | `MCP_OAUTH_AUTH_CODE_TTL_MINUTES` |
| `companion.enabled` | none: the default (false) while `CompanionSwitchContract` is unbound |
| `companion.grant_max_age_days` | `MCP_OAUTH_COMPANION_GRANT_MAX_AGE_DAYS` (180 by default, 1–3650) |
| `registrations_per_minute` | `MCP_OAUTH_REGISTRATIONS_PER_MINUTE` |
| `registrations_per_day` | `MCP_OAUTH_REGISTRATIONS_PER_DAY` (120 by default, 1–100000) |
| `authorize_requests_per_minute` | `MCP_OAUTH_AUTHORIZE_REQUESTS_PER_MINUTE` |
| `authorize_requests_per_client_per_minute` | `MCP_OAUTH_AUTHORIZE_REQUESTS_PER_CLIENT_PER_MINUTE` |
| `token_requests_per_minute` | `MCP_OAUTH_TOKEN_REQUESTS_PER_MINUTE` |
| `token_requests_per_client_per_minute` | `MCP_OAUTH_TOKEN_REQUESTS_PER_CLIENT_PER_MINUTE` |
| `revoke_requests_per_minute` | `MCP_OAUTH_REVOKE_REQUESTS_PER_MINUTE` |
| `revoke_requests_per_client_per_minute` | `MCP_OAUTH_REVOKE_REQUESTS_PER_CLIENT_PER_MINUTE` |
| `revocation_enabled` | none: the default (true) while `RevocationSwitchContract` is unbound |
| `registrations_global_cap` | `MCP_OAUTH_REGISTRATIONS_GLOBAL_CAP` |
| `unused_client_retention_hours` | `MCP_OAUTH_UNUSED_CLIENT_RETENTION_HOURS` |
| `revoked_retention_days` | `MCP_OAUTH_REVOKED_RETENTION_DAYS` |
| `retention.schedule` | `MCP_OAUTH_RETENTION_SCHEDULE` (true by default, raw boolean) |
| `mcp_auth_failures_per_minute` | `MCP_OAUTH_MCP_AUTH_FAILURES_PER_MINUTE` |
| `host_block_chunk_size` | none |
| `spec_revision` | `MCP_OAUTH_SPEC_REVISION` |
| `cimd.consent_displays_metadata_document_host` | none. Defaults to false. The product declares this once its consent page renders `metadataDocumentHost` |
| `cimd.max_document_bytes` | `MCP_OAUTH_CIMD_MAX_DOCUMENT_BYTES` |
| `cimd.timeout_seconds` | `MCP_OAUTH_CIMD_TIMEOUT_SECONDS` |
| `cimd.cache_min_seconds` | `MCP_OAUTH_CIMD_CACHE_MIN_SECONDS` |
| `cimd.cache_max_seconds` | `MCP_OAUTH_CIMD_CACHE_MAX_SECONDS` |
| `grant_binding_column` | none |
| `user_model` | none |
| `subject_provider` | `MCP_OAUTH_SUBJECT_PROVIDER` (null: `auth.guards.api.provider`) |
| `migrations.load` | `MCP_OAUTH_MIGRATIONS_LOAD` |
| `migrations.client_organisation_trigger` | none (default true). Set in the product config. |

## Commands

- `mcp-oauth:check` reports the admin setting (`on`, `off`, `unreadable` or
  `unbound (off)`), issuer, resource, keys and routes, and warns while
  `AdminSwitchContract` is unbound or retired published keys remain. It provisions the managed signing key on a migrated
  database when no external keys are configured and `mcp_enabled` is set. It verifies an
  external RSA pair is usable, including whether the two keys match. It
  exits 1 beside a foreign Passport or laravel/mcp OAuth route, or when
  enabled OAuth is unready, unavailable at the origin or has no session guard
  in `passport.guard`. It warns about the `array` cache store and about an
  `APP_URL` with an upper-case scheme or host, or with the default port
  (`https://host:443`). With Companion
  enabled, it exits 1 and warns when a shipped definition is missing,
  blocked by a host rule or its host policy cannot be read. It also prints
  how many client metadata rows have no Passport client left. It checks the
  live package tables, column types, declared lengths, nullability, indexes,
  grant foreign keys and client ownership trigger when configured. With the
  package tables installed, it also checks the configured Passport binding
  column, the `client_id` indexes on Passport's token and code tables, and
  required Access column types and minimum declared string widths, including while OAuth is off.
  Schema problems cause exit 1. An off installation before any package
  migration can still report healthy.
  `mcp-oauth:prune-unused-clients` deletes orphaned rows.
- `mcp-oauth:complete-revocations` completes leased Connected apps revocations
  after their lease expires. The package schedules it every five minutes.
- `mcp-oauth:rotate-keys` rotates a managed signing key. The previous public
  key remains valid for 24 hours. An external key or an active overlap blocks
  the command.
- `mcp-oauth:revoke-cimd-clients` revokes the existing grants and credentials of
  fetched CIMD clients while preserving their registrations. It refuses to run
  while CIMD is on.
- `mcp-oauth:prune-auth-code-exchanges {--dry-run}`
- `mcp-oauth:prune-unused-clients {--dry-run}`
- `mcp-oauth:prune-revoked {--dry-run}` previews the package rows that the prune
  would delete, including consent records that would expire during reconciliation.
  The product's grant store purges its own grants only during a live run.

## Events

Every class in `Qiick\McpOAuth\Events` above. The audit entry names written
through `AuditLoggerContract` (`oauth_consent_approved`, `oauth_grant_revoked`, …) are
public too; `docs/audit.md` lists them with their properties.

## Routes

`McpOAuthRoutes::register()` mounts, at the origin (Laravel adds `HEAD` to
every `GET`; `{mcp_path}` is `mcp-oauth.mcp_path`):

| Method | URI | Name |
| --- | --- | --- |
| `GET` | `/.well-known/oauth-authorization-server` and `/.well-known/oauth-authorization-server/{mcp_path}` | `mcp-oauth.authorization-server`, `mcp-oauth.authorization-server.mcp` |
| `GET` | `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/{mcp_path}` | `mcp-oauth.protected-resource`, `mcp-oauth.protected-resource.mcp` |
| `POST` | `/oauth/register` | `mcp-oauth.register` |
| `GET`, `POST`, `DELETE` | `/oauth/authorize` | `passport.authorizations.authorize`, `.approve`, `.deny` |
| `PUT`, `PATCH`, `OPTIONS`, `QUERY` | `/oauth/authorize` (answers 405) | `passport.authorizations.unsupported-method` |
| `GET` | `/oauth/authorize/effective-access` (only when `register()` gets a consent preview controller) | `passport.authorizations.effective-access` |
| `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, `QUERY` | `/oauth/authorize/effective-access` (with the preview; answers 405) | `passport.authorizations.effective-access-unsupported-method` |
| `POST` | `/oauth/token` | `passport.token` |
| `POST` | `/oauth/revoke` (always registered; 404 for every method while revocation is off) | `mcp-oauth.revoke` |
| `GET` | `/oauth/jwks` (managed signing keys only, advertised as `jwks_uri`) | `mcp-oauth.jwks` |

`McpOAuthAdminRoutes::register($permissionMiddleware)` mounts, inside the
product's group, under `mcp-oauth-clients` with names `mcp-oauth.admin.*`:
`GET /` (`index`), `POST {clientId}/block` (`block`), `POST bulk-block`
(`bulk-block`), `POST prune-unused` (`prune-unused`), `POST blocked-hosts`
(`blocked-hosts.store`) and `DELETE blocked-hosts/{blockedHostId}`
(`blocked-hosts.destroy`).
`McpOAuthSettingsRoutes::register()` mounts Connected apps under
`settings/connected-apps` with names `mcp-oauth.connected-apps.*`: `GET /`
(`index`) and `DELETE {grantId}` (`destroy`). The README describes each.

### Grant administration

When the bound `GrantStoreContract` implements `RevokedGrantHistoryContract`,
`GET /settings/connected-apps?include_revoked=1` also returns `revokedApps`.
Each item uses the usual Connected apps fields and adds `revokedAt` (ISO 8601)
and `revocationReason` (nullable enum value). The list shows only this user's
grants revoked within the last 30 days, newest first. Existing `connectedApps`
continues to contain only active grants. The prune command retains product
grants for at least 30 days for a history-capable store even if
`revoked_retention_days` is lower. The default `FakeGrantStore` leaves history
off. Erasure still removes a subject's applicable grant rows immediately.

In a first-party authenticated `web` group, call
`McpOAuthAdminRoutes::registerGrantOversight($permissionMiddleware)` and bind
`AdminGrantOversightContract` to the product's organisation permissions,
primary grant store and user roles. Scope rows and counts by the grant's
organisation even for shared clients. Return public user IDs in summaries and
never serialize the internal Passport identifiers. The routes stay available
while MCP OAuth is disabled.

| Method | URI | Name |
| --- | --- | --- |
| `GET` | `/mcp-oauth-organisations/{organisationId}/grants` | `mcp-oauth.admin.grants.index` |
| `DELETE` | `/mcp-oauth-organisations/{organisationId}/grants/{grantId}` | `mcp-oauth.admin.grants.destroy` |

The JSON list accepts `status=active` or `status=revoked`, `user` (public user
UUID), `client` (Passport client UUID), and `page` (1–1,000). It returns
`grants`, `total`, `page`, `pageSize` (50) and `counts.active` and
`counts.revoked`. `total` matches all filters. Each count matches the
organisation and user/client filters across all pages. The product supplies a
consistent ordering within its grant projection. The public organisation view
reports account-level revocation causes as `security`. Use stable reason codes
in the adapter and keep private account details in the product audit log.

Both routes check the actor's current organisation permission. For a revoke,
the package also confirms the exact grant exists within that organisation,
refuses any protected target (including super-administrators), and requires
`ConsentStepUpContract` with purpose `mcp-oauth.admin-revoke` and target
`<organisationId>/<grantId>`. Use the same assurance, freshness and
impersonation rules as consent approval. Send DELETE with the web group's
CSRF handling and expect HTTP 204 once the revocation completes. A 409 reports
that the credentials are disabled and the grant update is still pending. The
user's own Connected apps route reports the same 409 for a held grant. Use 423 from the confirmation
adapter when confirmation is required. Ordinary users use their own Connected
apps route. An upstream HTTP Basic challenge can coexist with the required
application session. Other Authorization schemes are refused.

Use the [account security action and refresh listener](audit.md#refresh-reuse-activity)
from the product's browser and audit flows.

## Tables

The package's migrations create `oauth_client_metadata`,
`oauth_blocked_redirect_hosts`, `oauth_consent_records`,
`oauth_auth_code_exchanges`, `oauth_grant_bindings`, `oauth_pending_revocations` and `oauth_signing_keys`, with the columns in
`docs/reference-schema.md`.
Passport's own tables stay as Passport publishes them, plus the product's grant
binding column on `oauth_access_tokens` (`grant_binding_column`) and an index
on `client_id` of `oauth_access_tokens` and `oauth_auth_codes`.
`vendor:publish --tag=mcp-oauth-binding-stub` publishes bigint and UUID
blueprints into `database/stubs/mcp-oauth` for the
[host-owned binding columns](reference-schema.md#passport-token-binding).

## Error codes

The `error` values on the wire are OAuth's, by surface. Every OAuth endpoint
also answers `temporarily_unavailable` (503) while the Passport keys are
missing. `/mcp` and the endpoints with a rate limit do so while the cache store
is unreachable. `/oauth/token` also does so when the database fails while it
issues tokens: a refresh was rolled back and can be repeated with the same token.

| Surface | `error` values |
| --- | --- |
| `GET /oauth/authorize` (RFC 6749 §4.1.2.1, RFC 8707) | `invalid_request`, `invalid_client`, `unsupported_response_type`, `invalid_target`; `access_denied` on a denial (league) |
| `POST /oauth/token` (RFC 6749 §5.2, RFC 8707) | `invalid_request`, `invalid_client`, `invalid_grant`, `unsupported_grant_type`, `invalid_scope`, `invalid_target`, and league's `server_error` |
| `POST /oauth/register` (RFC 7591 §3.2.2) | `invalid_request`, `invalid_client_metadata`, `invalid_redirect_uri` |
| `POST /oauth/revoke` (RFC 7009 §2.2.1) | `invalid_request`, `invalid_client` |
| `/mcp` Bearer challenge (RFC 6750 §3.1) | `invalid_token` (401), `insufficient_scope` (403) |

The token and revocation error descriptions are league's fixed strings. On
`/mcp`, `insufficient_scope` carries the description the product's
`GrantAuthorizerContract` returns.

## Deprecation policy

A minor release may add backed enum cases. Use a default arm when matching a
public enum such as `RevocationReasonEnum`.

This package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html):

- **Deprecation in minor releases:** a deprecated public API (class, method,
  interface, config key, environment variable, command, event, route) is marked
  `@deprecated`, listed in `CHANGELOG.md` under `Deprecated` and in
  `UPGRADING.md` with its replacement, and keeps working for at least one minor
  release.
- **Removal in major releases only:** nothing public is removed or changed
  incompatibly within a major version; removals wait for the next major.
- **Contracts the product implements:** adding a method to one, or a
  parameter to one of its methods (even an optional one), breaks every
  implementation, so it is a breaking change and waits for a major release.
  A minor release adds a capability as a new interface the product may
  implement in addition, as `InstallationGrantStoreContract` extends
  `GrantStoreContract`, and the package checks for it with `instanceof`.
- **Before 1.0.0:** a minor or a pre-release may break; every break is in
  `UPGRADING.md` before the tag. From `1.0.0` on, the API and the migrations are
  frozen and follow SemVer.
