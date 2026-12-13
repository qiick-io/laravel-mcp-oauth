# Upgrading

The first release candidate, `1.0.0-rc.1`, freezes the package's
`create_…` migrations. Later schema changes use new migrations. Published
betas used disposable schemas and could change the public API. From
`1.0.0` on, the API follows Semantic Versioning and the deprecation policy.

## Unreleased

The release candidate needs stable `qiick/laravel-outbound:^1.0`.
If the host pins an Outbound beta, update its Composer constraint before
installing the release candidate.

### `GrantStoreContract::revoke()` returns whether it revoked

`revoke(string $grantId, ?string $actorIdentifier, RevocationReasonEnum $reason)`
now returns `bool`: `true` only when this call moved the grant from active to
revoked, `false` when it was already revoked or is missing. Decide it in the
write itself, for example from a conditional update's row count, never from an
earlier read:

```php
public function revoke(string $grantId, ?string $actorIdentifier, RevocationReasonEnum $reason): bool
{
    return Grant::query()->whereKey($grantId)->whereNull('revoked_at')
        ->update(['revoked_at' => now(), 'revocation_reason' => $reason->value]) === 1;
}
```

A Connected apps revoke records its audit entry only when this returns `true`,
so a revoke on another path or an erasure that wins between its read and its
write gets no second entry. An implementation declaring `: void` no longer
satisfies the interface; `FakeGrantStore` returns the outcome.

### Companion and revocation switches: admin settings, not env

`MCP_OAUTH_COMPANION_ENABLED` and `MCP_OAUTH_REVOCATION_ENABLED` are removed.
The package config keeps the defaults (`companion.enabled` off,
`revocation_enabled` on) without reading the environment.

- To let an administrator change either one, bind `CompanionSwitchContract` or
  `RevocationSwitchContract` in a service provider's `register()` to an audited,
  permission-checked instance setting. The package resolves the binding on every
  read, from the current request's container, so a scoped binding is honoured in
  a long-lived worker such as Octane. A binding that throws reads as the safe
  state: Companion off, revocation on.
- `oauth/revoke` is now always registered. While revocation is off, every method
  answers 404 before the rate limiter, like a missing route, and the metadata
  omits `revocation_endpoint`, as before. A product route on `oauth/revoke` no
  longer takes that path when revocation is off.
- Remove both variables from the environment and carry the choice into the
  product setting. A published `config/mcp-oauth.php` that still reads them
  keeps honouring them while the contract is unbound, so replace each `env()`
  call with the literal default.
- Rebuild both caches in the same deploy (`php artisan config:cache` and
  `php artisan route:cache`). A config cache keeps the old values, and a route
  cache built while revocation was off has no `oauth/revoke` route, so the
  metadata could advertise a missing endpoint.

### OAuth on/off: the admin setting only

`MCP_OAUTH_ENABLED` and the `enabled` config key are removed. OAuth is on by
default and an administrator turns it off from the product UI.

- Bind `AdminSwitchContract` in a service provider's `register()` to the
  instance setting. `isEnabled()` returns `true` while the setting is unset and
  `false` (never an exception) when its store cannot be read. Write the setting
  only through `SwitchMcpOAuthAction`. The package resolves the binding on
  every read, so a scoped or per-request binding works; a factory that throws
  counts as off.
- Unbound counts as on: a ready product serves OAuth and `mcp-oauth:check`
  reports `Admin setting: unbound (on)` and asks for the binding, because
  without it an administrator cannot turn OAuth off.
- `mcp_enabled` (the product MCP flag) now also marks the package as wired.
  While it is null, OAuth stays off, boot does not check the adapters, and the
  package leaves Passport's grants and keys alone and schedules no retention
  jobs.
- Remove `MCP_OAUTH_ENABLED` from the environment and delete `enabled` from any
  published `config/mcp-oauth.php`. Left at `true` it is ignored and
  `mcp-oauth:check` warns. Left at anything else (`false`, `0`, `off`, empty,
  a typo) it fails safe: OAuth stays off whatever the admin setting says,
  `mcp-oauth:check` fails, console boots log a warning, and
  `SwitchMcpOAuthAction` refuses to switch on, until the line is removed. If
  an operator set it to `false`, carry that choice into the admin setting,
  then remove the line. With a cached configuration Laravel never reads
  `.env`, so the fail-safe sees only what the cache holds: run
  `php artisan config:cache` (or `config:clear`) after upgrading the package
  and after removing the line, as every deploy that changes `.env` must.
- `mcp_enabled` is parsed, not cast: a config key or closure that yields
  `off`, `no`, `false` or any value that is not a recognised true
  (`true`, `1`, `on`, `yes`) keeps OAuth off.
- Tests that set `mcp-oauth.enabled` bind `Qiick\McpOAuth\Testing\FakeAdminSwitch`
  instead (no server reset needed), or set `mcp_enabled` to null for a
  product that has not wired the package.

### Client ID Metadata Documents

Remove `MCP_OAUTH_CIMD_ENABLED` from the environment and delete the legacy
`cimd.enabled` entry in any published `config/mcp-oauth.php`. If an
administrator previously opted out through the environment, carry that
choice into the product's instance setting before deployment.
A leftover `MCP_OAUTH_CIMD_ENABLED` (or published `cimd.enabled`) at
anything but `true` keeps CIMD off and fails `mcp-oauth:check` until it is
removed; at `true` it is ignored and the check warns. Rebuild a cached
configuration after the upgrade and after removing the line, as above.

Bind `ClientMetadataDocumentSwitchContract` to the instance setting with
enabled as the default. Update the consent component to display
`client.metadataDocumentHost` alongside the existing name, callback host
and loopback warning, then declare the page ready with
`cimd.consent_displays_metadata_document_host = true` in the product config.
Until both integration steps are complete, fetched clients are refused.
Run `php artisan mcp-oauth:check` to verify readiness. See the
[consent page interface](docs/consent-page.md).

Turning the instance setting off suspends fetched clients and their refresh
tokens, which can resume after re-enabling if still valid. For incident
revocation, switch CIMD off, let in-flight requests finish, and run
`php artisan mcp-oauth:revoke-cimd-clients` on the affected instance.
Keep CIMD off during the sweep. The command preserves client registrations,
so clients can authorize again after re-enabling.

Dynamic Client Registration is deprecated. The endpoint and existing
registrations remain supported for compatibility. Use CIMD for new public
clients.

### RFC 9068 access tokens

Products change nothing. MCP access tokens now carry `typ: at+jwt`, `iss`,
`aud` = the resource, a pseudonymous `sub`, `client_id` and `scope`, and
`AccessTokenAuthenticator` refuses a token without them. Access tokens issued
before the upgrade are refused once with `invalid_token`; MCP clients refresh
or authorize again. Code that read an MCP token's `sub` as the user key, or its
`aud` as the client id, must read the token row instead (`user_id`,
`client_id`). An MCP token, old or new, no longer authenticates on Passport's
`api` guard or Passport's middleware, even with OAuth off; the
product's own Passport tokens still do. A client can still revoke a token
issued before the upgrade, and its refresh token with it.

### Default-on OAuth and signing key storage

OAuth is on by default. It follows the host's MCP availability and the
instance admin setting (see above); turn the setting off before deploying if
OAuth must stay off.

Apply the additive `create_oauth_signing_keys_table` migration on the Passport
connection and run `php artisan mcp-oauth:check` before serving traffic. Products
that publish their migrations must publish this file too. Existing Passport
environment and file keys keep signing as before. On deployments with no
external keys, the check provisions an encrypted key on the shared database.
Keep the same app keys on every replica. Roll back application code without
rolling back the signing table if you intend to return to managed keys.

### Pending consent subjects

Apply the additive `create_oauth_pending_authorization_subjects_table` migration
on the Passport connection. Products that publish their migrations must publish
this file too. A consent page writes the person's row there, and
`McpOAuthEraser` turns it into a tombstone.

### Upgrading from a beta

Published betas used disposable databases. Laravel records migration file
names, so `php artisan migrate` will not replay a create migration that ran
on a beta.

1. Select the disposable beta database in the application's configuration.
   `php artisan migrate:fresh --seed` drops **every** table on that connection.
2. Run `php artisan migrate:fresh --seed` with the new package installed.
3. Run `php artisan mcp-oauth:check` before serving traffic. It compares the
   live package schema against the current migrations and names each mismatch.

If the product owns populated tables, keep the data and bring the schema up
to date with product migrations.

### Before the release candidate: recreate the package tables

The `create_…` migrations define the release candidate schema.
Recreate the package tables from a beta, including any existing
`oauth_grant_bindings` table. Its create migration installs the optional
ownership trigger. The beta-only upgrade migration has been removed. Run Access's
principal and resource grant migrations first, on the same connection as
Passport. Every date column is `dateTime`, `created_at` of
`oauth_consent_records` and `oauth_auth_code_exchanges` has no database
default, `created_at` / `updated_at` are NOT NULL on the other two tables,
`oauth_consent_records` has nullable `organisation_id` and `principal_id`,
`oauth_auth_code_exchanges` snapshots `organisation_id`,
`oauth_client_metadata` has nullable `organisation_id` (null is global),
`oauth_consent_records.correlation_id` is 128 characters, and the
identifier columns (user and request ids, the code id, the blocked host and
the client metadata URL digest) take a binary NO PAD collation on MySQL and
MariaDB. `oauth_client_metadata.metadata_document_url_sha256` is now
`metadata_document_url_digest` (`sha256:<hex>`), and the unused
`metadata_document_sha256`, `registration_access_token_hash` and
`registration_access_token_expires_at` columns are gone. Code
or tests that insert into the two append-only tables with the query builder
now set `created_at` themselves.

Install an Access revision with the [principals and resource grant schema](https://github.com/qiick-io/laravel-access/pull/112)
and run those migrations before the OAuth grant binding migration. Then recreate
the package tables on a development or test database (check which database
`.env` points at first), in this order:

1. **Package migrations not published** (the default, `migrations.load`
   true): update the package, then run `php artisan migrate:fresh`.
2. **Migrations published** (`--tag=mcp-oauth-migrations`, `migrations.load`
   false), in this order, because a rollback needs the file names the
   `migrations` table recorded:
   1. Roll back only the package migrations that ran, while their old files are
      still in `database/migrations`, by naming each file:

      ```bash
      php artisan migrate:rollback \
          --path=database/migrations/<date>_create_oauth_client_metadata_table.php \
          --path=database/migrations/<date>_create_oauth_blocked_redirect_hosts_table.php \
          --path=database/migrations/<date>_create_oauth_consent_records_table.php \
          --path=database/migrations/<date>_create_oauth_auth_code_exchanges_table.php
      ```

      Also include the binding and beta upgrade migration paths if the
      beta ran them. Use the actual paths and batches from `migrate:status`.
      Never a plain `migrate:rollback`: the package's migrations often share
      a batch with the product's, and that would drop the product's tables
      too. `--path` limits the rollback to these files within one batch: the
      latest, or the one `--batch=<n>` names (`php artisan migrate:status`
      shows each file's batch). If the package files are in different batches, skip
      this step and rebuild the whole development database with
      `migrate:fresh` in step 4 (it drops every table).
   2. Delete the old package migration files listed in step 1. Do not publish on
      top of them: Laravel gives each publish a new date, so the app would hold
      two `create_` migrations per table.
   3. Publish once: `php artisan vendor:publish --tag=mcp-oauth-migrations`.
   4. Run `php artisan migrate`, or `php artisan migrate:fresh` if you skipped
      step 1 (deleted files are no longer rolled back, and a plain `migrate`
      would then fail on the existing tables).

### Re-consent under an Access ceiling

Revoke previous beta credentials and ask clients to re-consent. A standalone
Passport token or code has no approved ceiling and cannot acquire one during
exchange or refresh. Bind `GrantCeilingContract` and provision Access ceilings
using the approved resource choices. Implement `isCeilingForDecision()` to
verify the persisted Access permissions before approval commits. Update
`GrantStoreContract::replace()` to replace within `(client, user, organisation)`
and commit its changes on Passport's connection. Remove the obsolete
`GrantStoreContract::activeFor()` lookup. Organisation options use UUIDs.

Update `GrantAuthorizerContract::authorize()` to accept `GrantOperationData`.
Pass the binding on the verified `GrantRecordData` to Access and apply the
operation against its live perimeter. The generic MCP transport has no concrete
operation until a tool is selected. Use `RetireGrantBindingAction` in the same
transaction as product revocation or an Access ceiling change. Retirement
advances the binding version and releases the principal references. Fresh
consent is required after a ceiling change. Replace direct ownership updates
with `ReassignClientOrganisationAction`, including moves to and from global
ownership. Its transaction revokes the old credentials before setting the new
owner. The transfer records both organisation IDs and emits
`McpClientOrganisationReassignedEvent` after commit. Rebuild the beta schema
as described above before issuing new credentials.

The ownership trigger is an additional database-level defence and is enabled
by default. MySQL with binary logging can require privileges that a managed
database withholds. On a recognised privilege denial, the migration logs a
warning and continues with the application guard. To skip the attempt, set
`MCP_OAUTH_MIGRATIONS_CLIENT_ORGANISATION_TRIGGER=false` before migrating.
Updating this setting on an existing schema does not drop an installed trigger.
Use the ownership action for every transfer. Direct SQL bypasses the model guard,
so do not use it to transfer ownership on databases without the trigger.
Run `php artisan mcp-oauth:check` after migrating. It exits 1 if an installed
package table, column, index or grant constraint is incompatible, or if the
configured trigger is missing or invisible. A deployment that explicitly
disables the trigger still uses the ownership action for transfers.
See [the public API](./docs/public-api.md).

If you published the config (`config/mcp-oauth.php`), edit it too: change
`env('MCP_OAUTH_LOAD_MIGRATIONS', true)` to `env('MCP_OAUTH_MIGRATIONS_LOAD',
true)` before renaming the variable in `.env`. The published file wins over
the package's, so renaming only the variable would turn migration loading
back on (the old name is unset, so its default `true` applies). Then run
`php artisan config:clear`, or `config:cache` where you cache it.

### Erasure and export: one user provider, existing clients

Use `organisationId` to narrow export and erasure to tenant-attributed package
data. Remove catches for `OrganisationScopeUnsupportedException`. Tenant
selection uses the snapshots and bindings even after the code or product grant
is gone. The protections against ambiguous Passport user providers still apply.

`McpOAuthEraser` and `McpOAuthExporter` now cover all of the person's Passport
auth codes, access tokens and refresh tokens of existing clients, not only
those of clients the package registered: a client whose
`oauth_client_metadata` row was lost cannot be told apart from the product's
own. A product that erases its own Passport credentials as well keeps
working: the second delete finds nothing. The export marks credentials of
clients without metadata with `client_registered` false.

They act on the people of one user provider: the new
`mcp-oauth.subject_provider` (`MCP_OAUTH_SUBJECT_PROVIDER`), else
`auth.guards.api.provider`. They throw `AmbiguousSubjectAttributionException`
before touching anything while the Passport clients do not tie a user key to
one person: a client of another provider, or a client without a provider while
more than one provider is configured. Run `mcp-oauth:check` after upgrading;
it names each problem and its fix.

No Passport row records which provider a providerless client's tokens were
issued under: before changing the user provider those clients serve, revoke
or prune their existing tokens and codes. Restoring a deleted Passport client
under its old id is not supported.

Credentials whose client row is gone are attributed to no one:
`mcp-oauth:prune-unused-clients` deletes them, registered or not. Run it
before an erasure if they must be gone too.

### Renamed and changed public names

Before enabling OAuth after the beta reset, update the product consent page
and adapters for `AdminSwitchContract::isEnabled()`, `GrantRecordData::isRevoked`,
`ConsentOptionData::isGrantable`, `ConsentDecisionData::hasAllResources`,
`ConsentOptionsData::isResourceSelectionRequired` and `ClientInfoData::isNameSelfAsserted`.
The advanced consent rows have stable keys. The page translates pairing and
operator notices from their structured props.

The default Passport binding column is now `grant_binding_id`. Set
`mcp-oauth.grant_binding_column` to your existing column name when keeping a
product-owned column. The stubs leave the product to choose its FK target.
Store Companion thumbprints in a `string(128)` column using the tagged value
provided to the grant adapter.

| Before (beta) | 1.0 |
| --- | --- |
| route `mcp.oauth.register` | `mcp-oauth.register` |
| route `mcp.oauth.revoke` | `mcp-oauth.revoke` |
| route `mcp.oauth.authorization-server`, `.mcp` | `mcp-oauth.authorization-server`, `.mcp` |
| route `mcp.oauth.protected-resource`, `.mcp` | `mcp-oauth.protected-resource`, `.mcp` |
| `GrantStoreContract::revokeAllForClient($clientId, $actorIdentifier)` | `revokeAllForClient($clientId, $actorIdentifier, RevocationReasonEnum $reason)`: store `$reason` as you do for `revoke()` |
| `McpRevokedRecordsPurgedEvent::$cutoffIso8601` (string) | `$cutoff` (`\DateTimeImmutable`; `->format(DATE_ATOM)` gives the old value) |
| `McpUnusedClientsPrunedEvent::$cutoffIso8601` (string) | `$cutoff` (`\DateTimeImmutable`) |
| env `MCP_OAUTH_LOAD_MIGRATIONS` | `MCP_OAUTH_MIGRATIONS_LOAD` (config key `migrations.load` unchanged); the old name, if still set, stops the config from loading with an error naming the new one |
| command `mcp-oauth:purge-revoked` | `mcp-oauth:prune-revoked` (update any `Schedule::command()` line of your own) |
| cache key `mcp-oauth:cimd:<sha256>` | `mcp-oauth:v1:cimd:<sha256>` (old entries expire on their own) |

There are no aliases. Search the product for `mcp.oauth.` route names it
generates URLs from (`route()`, `Route::has()`, Wayfinder), for its
`GrantStoreContract` implementation, and for listeners of the two events.
laravel/mcp's own `mcp.oauth.*` names are not the package's and stay as they are.

### Role suffixes and clearer names

Every public type now ends with its role suffix, the "door" jargon is gone, and
the provider and commands sit where the other qiick packages keep them.
Nothing else changed: routes, payloads, events, config keys, enum values and
Artisan names are the same. There are no aliases: update imports, bindings,
type hints and the provider name in any manual registration with the table
below (a search and replace on the short name is enough), then clear the
config, route and event caches.

| Previous class | Current class |
| --- | --- |
| `Contracts\AdminSwitch` | `Contracts\AdminSwitchContract` |
| `Contracts\ApiKeyDoor` | `Contracts\ApiKeyAuthenticatorContract` |
| `Contracts\AuditLogger` | `Contracts\AuditLoggerContract` |
| `Contracts\ConsentProvider` | `Contracts\ConsentProviderContract` |
| `Contracts\ConsentView` | `Contracts\ConsentViewContract` |
| `Contracts\GrantAuthorizer` | `Contracts\GrantAuthorizerContract` |
| `Contracts\GrantStore` | `Contracts\GrantStoreContract` |
| `Contracts\McpCredentialBinder` | `Contracts\McpCredentialBinderContract` |
| `Contracts\OAuthUserResolver` | `Contracts\OAuthUserResolverContract` |
| `Data\AuthorizationDecision` | `Data\AuthorizationDecisionData` |
| `Data\ClientInfo` | `Data\ClientInfoData` |
| `Data\ConsentDecision` | `Data\ConsentDecisionData` |
| `Data\ConsentOption` | `Data\ConsentOptionData` |
| `Data\ConsentOptions` | `Data\ConsentOptionsData` |
| `Data\ConsentPage` | `Data\ConsentPageData` |
| `Data\GrantRecord` | `Data\GrantRecordData` |
| `Data\RevocationReason` | `Enums\RevocationReasonEnum` |
| `Http\Middleware\McpBearerDoorMiddleware` | `Http\Middleware\McpBearerAuthenticationMiddleware` |
| `Testing\FakeApiKeyDoor` | `Testing\FakeApiKeyAuthenticator` |
| `McpOAuthServiceProvider` | `Laravel\McpOAuthServiceProvider` |
| `Console\McpOAuthCheckCommand` | `Console\Commands\CheckMcpOAuthCommand` |
| `Console\PruneAuthCodeExchangesCommand`, `Console\PruneUnusedClientsCommand` | `Console\Commands\…` (same class names) |
| `Console\PurgeRevokedRecordsCommand` | `Console\Commands\PruneRevokedRecordsCommand` (the command is now `mcp-oauth:prune-revoked`) |
| `Traits\UsesPassportConnectionTrait` | `Models\Concerns\UsesPassportConnectionTrait` |

All names are under `Qiick\McpOAuth\`. Package discovery picks up the moved
provider; an app that lists it in `bootstrap/providers.php` updates that line.
Drain queued jobs that serialise a renamed DTO or the enum before deploying.

## 1.0.0-beta.2

Compare any published migration copies with the three revised package
`create_…` migrations below. Bring the copies up to date and test them on a
fresh development database. Check the configured database before using
`migrate:fresh`. Use the vendor migrations for Passport tables.

`qiick/laravel-outbound` is now a runtime dependency for Client ID Metadata
Documents (CIMD). This beta accepts `^0.2.0-beta.4 || ^1.0`. The first release
candidate and stable `1.0.0` require Outbound `^1.0`
([#78](https://github.com/qiick-io/laravel-mcp-oauth/issues/78)). Outbound's
auto-discovered provider loads its webhook migrations and schedules webhook
retention by default. If the application uses Outbound only for CIMD, add
`qiick/laravel-outbound` to the root Composer `extra.laravel.dont-discover`
list before running package discovery again. CIMD uses the Outbound library
factory directly. Applications using Outbound's webhook features should keep
the provider and follow its own upgrade guide.

This beta used `MCP_OAUTH_CIMD_ENABLED` for public clients using HTTPS
identifiers and authorization code with PKCE. See the unreleased section's
[CIMD settings migration](#client-id-metadata-documents) when upgrading from
this beta. Register each callback URI exactly as used by the client, within
the redirect policy.

The `create_oauth_consent_records` migration adds the nullable JSON
`resource_scopes` column. Products that register extra protected resources
also persist the approved map in their own grant table, as described in
[the reference schema](docs/reference-schema.md).

The client metadata and auth-code exchange `create_` migrations also add
`has_per_install_grants` and `expires_at` for Companion. An existing
`GrantStore` stays compatible. Products enabling per-install grants implement
`InstallationGrantStoreContract`, persist the installation and consent time
with the grant, store its `companion_jkt` key thumbprint and include those
grants in erasure. The `companion.grant_max_age_days` setting defaults to 180
for older config copies.

Products can reserve shipped Companion metadata during boot.
`companion.enabled` defaults to false. A previously fetched registration for
the same identifier moves to the shipped callback policy on authorize and its
existing credentials are revoked. The consent client props can carry a trusted
`operatorName` for a first-party registration. Keep each shipped callback
HTTPS URI exact and verify the enabled definition with `mcp-oauth:check`.

Older published or cached configuration copies inherit newly shipped nested
keys. Present invalid values fail application boot with the configured key in
the error. If your published file casts `MCP_OAUTH_ENABLED` or
`MCP_OAUTH_LOAD_MIGRATIONS` to bool, copy the shipped entries before
regenerating the configuration cache. This lets boot validate the raw values.

## 1.0.0-beta.1

The first release. A first install follows the README (*Install*):

```bash
composer require qiick/laravel-mcp-oauth:1.0.0-beta.1
php artisan vendor:publish --tag=mcp-oauth-config
php artisan vendor:publish --tag=passport-migrations
php artisan vendor:publish --tag=mcp-oauth-migrations
php artisan passport:keys
```

Add the [host migration for the Passport token binding columns](docs/reference-schema.md#passport-token-binding),
then run `php artisan migrate`. Bind the product adapters (`AdminSwitch`, `GrantStore`, `ConsentProvider`,
`GrantAuthorizer`, `ApiKeyDoor`, `McpCredentialBinder`, `AuditLogger`), call
`McpOAuthRoutes::register()`, and keep OAuth off until `mcp-oauth:check` is green.

### From the develop branch before the beta

A product that ran the package from `develop` before this tag takes these steps:

- Beta.1 introduced the package retention schedule. On `develop`, the package
  schedules `mcp-oauth:prune-unused-clients` hourly, and schedules
  `mcp-oauth:prune-revoked` and `mcp-oauth:prune-auth-code-exchanges` daily.
  Remove your own `Schedule::command('mcp-oauth:…')` lines, or keep them and set
  `MCP_OAUTH_RETENTION_SCHEDULE=false`: with both, each job is scheduled twice,
  and `onOneServer()` does not merge two schedule entries. Run
  `php artisan config:cache` again after setting the variable: a config cache
  built before this release has no `retention.schedule` key, so the package
  schedule stays on. A value that is not a boolean (`flase`) now stops the boot
  with an error naming `retention.schedule`. Republish the config
  (`--tag=mcp-oauth-config`) to see the key; without it the default (on)
  applies. On more than one server, the single-server lock needs a cache store
  every server shares (database, Redis, Memcached, DynamoDB).
- Every event class now ends with `Event` (fleet convention F5); update each
  listener, `Event::fake()` and `Event::assert*()` call:

  | Before | After |
  | --- | --- |
  | `McpClientBlocked` | `McpClientBlockedEvent` |
  | `McpClientRegistered` | `McpClientRegisteredEvent` |
  | `McpConsentApproved` | `McpConsentApprovedEvent` |
  | `McpConsentDenied` | `McpConsentDeniedEvent` |
  | `McpGrantRevoked` | `McpGrantRevokedEvent` |
  | `McpOAuthDisabled` | `McpOAuthDisabledEvent` |
  | `McpOAuthEnabled` | `McpOAuthEnabledEvent` |
  | `McpPassportKeysMissing` | `McpPassportKeysFoundMissingEvent` |
  | `McpRedirectHostBlocked` | `McpRedirectHostBlockedEvent` |
  | `McpRedirectHostUnblocked` | `McpRedirectHostUnblockedEvent` |
  | `McpRefreshTokenReused` | `McpRefreshTokenReusedEvent` |
  | `McpRevokedRecordsPurged` | `McpRevokedRecordsPurgedEvent` |
  | `McpTokenRevoked` | `McpTokenRevokedEvent` |
  | `McpUnusedClientsPruned` | `McpUnusedClientsPrunedEvent` |

  The namespace (`Qiick\McpOAuth\Events`), the constructor arguments and the
  audit entry names (`oauth_consent_approved`, …) do not change.
- `GrantRecord` has three optional fields, `revokedAt`, `revocationReason` and
  `metadata`: a `GrantStore` should fill the first two for revoked grants.
  `RevocationReason` gained `Security`: a `match` over it needs a default arm.
- `McpOAuthServer::SUPPORTED_GRANT_TYPES` and `SUPPORTED_CODE_CHALLENGE_METHODS`
  are now the static methods `supportedGrantTypes()` and
  `supportedCodeChallengeMethods()`, and `RegisterClientController::MAX_BODY_BYTES`
  is gone (the limit is still 65 536 bytes).
- If you already ran the blocked redirect hosts migration on PostgreSQL or
  SQLite, add the index in place:

  ```sql
  CREATE INDEX IF NOT EXISTS oauth_blocked_redirect_hosts_created_by_index
      ON oauth_blocked_redirect_hosts (created_by);
  ```

  MySQL and MariaDB already index the foreign key.
- `GrantStore` has a new method, `purgeRevokedBefore(\DateTimeImmutable $cutoff): int`:
  delete grants revoked before the cutoff and return the number deleted.
- Clients registered via DCR before `oauth_client_metadata` existed have no
  metadata row and are refused at authorize and token; they register again.
- `oauth_client_metadata` has a new column, `first_authorized_at`, added to its
  `create_` migration: until the first stable release the migrations are
  edited in place, so run `migrate:fresh` (and re-seed) on any database that
  already ran them. Without the column, approving a client fails with an SQL
  error.
- The consent and authorization-code exchange `create_` migrations also
  changed for erasure. Re-publish any customized copies and carry forward the
  nullable consent columns and the indexed `oauth_auth_code_exchanges.user_identifier`
  column before rebuilding a pre-release development or test database.
