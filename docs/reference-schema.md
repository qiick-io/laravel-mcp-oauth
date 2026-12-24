# Reference schema

Column types, indexes and FK actions for the package-owned tables the provider
loads via `loadMigrationsFrom` (publish tag `mcp-oauth-migrations` remains for
apps that customise them), and for the product-owned grant binding columns on
`oauth_access_tokens`. Verified on SQLite, PostgreSQL, MySQL and MariaDB.

Core migrations are auto-loaded when `mcp-oauth.migrations.load` is true
(default). **If you publish the migrations while `load` is still true,
`migrate` creates each table twice** (once from the package path, once from
`database/migrations`). After `vendor:publish --tag=mcp-oauth-migrations`, set
`mcp-oauth.migrations.load` to `false` (or `MCP_OAUTH_MIGRATIONS_LOAD=false`)
so only the app-owned copies run. Optional/future tables (PAR, DPoP) stay
publish-only. Frozen since `1.0.0-rc.1`. Changes use additive migrations. Each table has its own `create_`
file so a product that already has `oauth_blocked_redirect_hosts` can
publish and customise only what it needs. Passport’s columns are never altered
(one migration [indexes `client_id`](#passport-base-tables));
a schema test scrapes Passport 13 migration `Schema::create` names (plus the
reserved `oauth_personal_access_clients`) and asserts that no other package
migration touches those tables, and that this one only adds and drops an index.

`oauth_blocked_redirect_hosts.created_by` references the table of
`config('mcp-oauth.user_model')`, falling back to
`config('auth.providers.users.model')` (default `users`).

Run Access's principal and resource grant migrations before the OAuth grant
binding migration. `principals`, `resource_grants`, Passport and the package's
stores share the primary database. The product owns ceiling issuance and the
lifecycle of its grant and principal rows.
The schema check accepts Laravel Access's native `enum('allow','deny')` for
`resource_grants.effect` on MySQL and MariaDB, alongside its string representation.

Every date column is `dateTime`, holding UTC, past events (`created_at`,
`revoked_at`, `first_authorized_at`) included: MySQL `TIMESTAMP` ends on
2038-01-19 and converts through the session time zone, and these tables will
outlive that date. No column has a database clock default: `created_at` of
the append-only tables is written by the model in UTC, because a PostgreSQL
`CURRENT_TIMESTAMP` default is the session's local time.

Identifiers compared byte for byte (`oauth_consent_records.user_identifier`
and `correlation_id`, `oauth_auth_code_exchanges.auth_code_id` and
`user_identifier`, `oauth_blocked_redirect_hosts.host`, and
`oauth_client_metadata.metadata_document_url_digest`) take a binary NO PAD collation on MySQL
(`utf8mb4_0900_bin`) and MariaDB (`utf8mb4_nopad_bin`), so case and trailing
spaces stay distinct as on PostgreSQL and SQLite.

## `oauth_client_metadata` (package, MUST / M3)

One row per Passport client. UUID v7 `id` (model). `token_endpoint_auth_method`
is nullable with **no** database default (registration writes the value).

| Column | Type | Null | Default | Index |
| --- | --- | --- | --- | --- |
| `id` | uuid | no | UUID v7 | PK |
| `client_id` | uuid | no | — | unique; no foreign key to `oauth_clients` (a published Passport migration runs after this one), `mcp-oauth:prune-unused-clients` deletes rows whose client is gone |
| `organisation_id` | uuid | yes | null | index. Null is a global client. Use `ReassignClientOrganisationAction` to transfer ownership and retire prior credentials. |
| `registration_source` | string(16) | no | — | index, `dcr`, `cimd` or `companion` |
| `spec_revision` | string(16) | yes | null | — |
| `application_type` | string(16) | yes | null | — |
| `client_uri`, `logo_uri`, `tos_uri`, `policy_uri` | string(2048) | yes | null | — |
| `contacts` | json | yes | null | — |
| `software_id`, `software_version` | string | yes | null | — |
| `software_statement` | text | yes | null | — |
| `token_endpoint_auth_method` | string(128) | yes | **none** | — |
| `jwks_uri` | string(2048) | yes | null | — |
| `jwks` | json | yes | null | — |
| `client_id_issued_at` | dateTime | yes | null | — |
| `first_authorized_at` | dateTime | yes | null | — (set at the first approval; keeps the client out of the unused-client prune after its grant is purged) |
| `client_secret_expires_at` | dateTime | yes | null | — |
| `metadata_document_url` | text | yes | null | Wire identifier for fetched or pre-registered clients |
| `metadata_document_url_digest` | string(160), binary collation | yes | null | unique; the format-tagged digest of `metadata_document_url`, `sha256:<hex>` (the only format); lookups compare the exact URL afterwards |
| `metadata_document` | json | yes | null | — |
| `metadata_document_etag` | string | yes | null | — |
| `metadata_document_fetched_at` | dateTime | yes | null | — |
| `metadata_document_expires_at` | dateTime | yes | null | index |
| `metadata_document_status` | string(16) | yes | null | — |
| `metadata_document_error` | string(512) | yes | null | — |
| `require_pushed_authorization_requests` | boolean | no | false | — |
| `dpop_bound_access_tokens` | boolean | no | false | — |
| `has_per_install_grants` | boolean | no | false | Trusted Companion enrollment flag |
| `revoked_at` | dateTime | yes | null | index |
| `revocation_reason` | string(32) | yes | null | — |
| `retention_until` | dateTime | yes | null | index |
| `metadata` | json | yes | null | — |
| `schema_version` | unsignedSmallInteger | no | 1 | — |
| `created_at` / `updated_at` | dateTime | no | none (model writes UTC) | — |

Dynamic registration writes the validated client and logo URLs, terms and
policy URLs, contacts, software ID and version, and the web or native
`application_type`. It returns `client_id_issued_at` in epoch seconds. The
public authorization-code profile uses PKCE and token authentication method
`none`. The `jwks_uri`, `jwks` and `software_statement` columns are reserved
for profiles with their own validation and trust policy.

## `oauth_blocked_redirect_hosts` (package, MUST / M6)

| Column | Type | Null | Default | Index |
| --- | --- | --- | --- | --- |
| `id` | bigIncrements | no | — | PK (internal) |
| `public_id` | uuid | no | UUID v7 | unique (wire) |
| `host` | string, binary collation | no | — | unique (ASCII) |
| `host_original` | string(1024) | yes | null | — |
| `match_mode` | string(24) | no | `host_and_subdomains` | — (`exact` blocks the host only; any other value also blocks subdomains) |
| `reason` | string(512) | yes | null | — |
| `expires_at` | dateTime | yes | null | index |
| `metadata` | json | yes | null | — |
| `schema_version` | unsignedSmallInteger | no | 1 | — |
| `created_by` | foreignId → user model table | yes | null | FK via `mcp-oauth.user_model`, null on delete |
| `created_at` / `updated_at` | dateTime | no | none (model writes UTC) | — |

## `oauth_consent_records` (package)

Append-only for normal application writes. Fleet erasure scrubs identifying
columns in place. Package grant revocations set `retention_until` on open
approvals, and the retention job fills remaining deadlines using the product's
revocation time when available. It then removes expired evidence. There is no
`updated_at`.

| Column | Type | Null | Default | Index |
| --- | --- | --- | --- | --- |
| `id` | uuid | no | UUID v7 | PK |
| `client_id` | uuid | no | — | index |
| `user_identifier` | string(64), binary collation | yes | null | index |
| `grant_id` | uuid | yes | null | index |
| `organisation_id` | uuid | yes | null | composite index with `user_identifier`. Records the verified tenant at the decision, including a denial from an established tenant context. |
| `principal_id` | uuid | yes | null | index. Snapshot of the verified Access principal, retained when that principal is deleted and cleared at erasure. |
| `decision` | string(16) | no | — | — |
| `redirect_uri` | text | yes | null | — |
| `redirect_host` | string | yes | null | — |
| `client_name` | string | yes | null | — (the client name the consent page showed) |
| `metadata_document_host` | string | yes | null | — (the CIMD document host the consent page showed; null for other clients) |
| `resource` | string(512) | yes | null | — |
| `resource_scopes` | json | yes | null | Complete resource-to-scope map shown at approval or denial for a registered resource |
| `requested_scopes` | json | no | — | — |
| `granted_scopes` | json | yes | null | — |
| `role` | string | yes | null | — |
| `resources` | json | yes | null | — |
| `all_resources` | boolean | no | false | — |
| `attributes` | json | yes | null | — |
| `consent_version` | string(32) | yes | null | — |
| `locale` | string(16) | yes | null | — |
| `ip_address` | string(45) | yes | null | — |
| `user_agent` | string(512) | yes | null | — |
| `correlation_id` | string(128), binary collation | yes | null | — (the fleet request id, the http-basics `request_id` context, when one is set; a longer value is not stored, never cut) |
| `retention_until` | dateTime | yes | null | index |
| `metadata` | json | yes | null | — |
| `schema_version` | unsignedSmallInteger | no | 1 | — |
| `created_at` | dateTime | no | none (model writes UTC) | index |

## `oauth_auth_code_exchanges` (package, MUST / RFC 9700 §4.5)

The exact grant and organisation of an authorization code, recorded at
issuance. A pending row keeps the code's expiry until consumption. A consumed code presented again (before or
after it expired) revokes that grant and every token bound to it. Passport does not link tokens
to their code and its tables are never altered, hence this side table.

**M7 exception:** no UUID `id`. The row is keyed by Passport's code id; it is
technical, never leaves the database and never appears on the wire, so a
public id would identify nothing anyone asks for. It still carries `metadata`
and `schema_version`. The pending revocation and signing key tables need no
`metadata` column.

| Column | Type | Null | Default | Index |
| --- | --- | --- | --- | --- |
| `auth_code_id` | string(100), binary collation | no | — | PK (Passport `oauth_auth_codes.id`) |
| `grant_id` | uuid | no | — | index |
| `expires_at` | dateTime | yes | null | index, pending code expiry, cleared at consumption |
| `user_identifier` | string(64), binary collation | yes | null | index, preserves erasure lookup after the original code expires |
| `organisation_id` | uuid | yes | null | composite index with `user_identifier`, preserves tenant attribution after the code or grant is deleted |
| `metadata` | json | yes | null | — |
| `schema_version` | unsignedSmallInteger | no | 1 | — |
| `created_at` | dateTime | no | none (model writes UTC) | index (future prune after the refresh-token TTL) |

## `oauth_grant_bindings` (package)

One immutable binding per consented grant UUID. Refresh inherits the original
grant ID. Re-consent creates a new grant and ceiling. Retiring a binding or
deleting it denies the credential at the Access perimeter.

The principal and ceiling foreign keys restrict deletion while the binding is
live. Retirement clears both references and advances `ceiling_version` in the
same update that sets `revoked_at`. The retired row remains available for
export or erasure until `mcp-oauth:prune-revoked` removes it.

`ReassignClientOrganisationAction` owns changes to `oauth_client_metadata.organisation_id`.
The model rejects ordinary saves and bulk updates of ownership. The optional
`oauth_client_organisation_guard` trigger also rejects direct SQL ownership
updates while a binding is unretired. The migration attempts to install it by
default. Set `mcp-oauth.migrations.client_organisation_trigger` to false
(set `mcp-oauth.migrations.client_organisation_trigger` to `false` in product config) before migrating to
skip installation. A recognised trigger privilege denial also skips installation
and logs a warning. MySQL binary logging can impose additional privileges.
The MySQL trigger clause requires 8.0.29 or later. PostgreSQL's trigger
replacement syntax requires 14 or later. The package supports MySQL 8.4+ and
MariaDB 10.11+.
[MySQL 8.0.29 release notes](https://dev.mysql.com/doc/relnotes/mysql/8.0/en/news-8-0-29.html),
[MySQL trigger privileges](https://dev.mysql.com/doc/refman/8.4/en/create-trigger.html),
[PostgreSQL 14 release notes](https://www.postgresql.org/docs/14/release-14.html),
[MariaDB trigger syntax](https://mariadb.com/docs/server/server-usage/triggers-events/triggers/create-trigger).
`mcp-oauth:check` inspects the database catalog and reports status independently
of configuration. A database role without catalog visibility can only report
that the trigger is absent or not visible.

| Column | Type | Null | Default | Index |
| --- | --- | --- | --- | --- |
| `grant_id` | uuid | no | — | PK, the product grant's public ID |
| `client_id` | uuid | no | — | leads the replacement index with `principal_id` and `revoked_at` |
| `user_identifier` | string(64), binary collation | no | — | index |
| `passport_binding_key` | string(64), binary collation | no | — | unique, the product token column's internal key |
| `organisation_id` | uuid | yes | null | composite index with `user_identifier`. Null is installation scope. |
| `principal_id` | uuid | yes | null | indexed FK to `principals.id`, restrict delete, cleared on retirement |
| `ceiling_principal_id` | uuid | yes | null | unique FK to `principals.id`, restrict delete, cleared on retirement |
| `ceiling_version` | unsignedSmallInteger | no | 1 | increments when the binding is retired |
| `revoked_at` | dateTime | yes | null | index |
| `expires_at` | dateTime | yes | null | index |
| `created_at` | dateTime | no | — | UTC creation time |
| `updated_at` | dateTime | yes | null | UTC creation or retirement time. The package always writes it. The column accepts null for existing data. |
| `schema_version` | unsignedSmallInteger | no | 1 | Row format |
| `metadata` | json | yes | null | Reserved for structured binding metadata |
| `revocation_reason` | string(32) | yes | null | Reason when known |

## `oauth_pending_revocations` (package)

On `passport.connection`. A Connected apps revoke claims its grant's operation
(one per grant, under the client's lock, only while the grant is active, with
a five-minute lease) before it writes the product's grant, and deletes it in
the commit that records the revoke, so a row outlives only a revoke that
failed or stopped. Every claim gives the row a new `id`. Once the lease ran
out, `mcp-oauth:complete-revocations` claims it and completes the revoke,
recording the one audit entry for a grant revoked with the row's `reason`, revoking a grant still
active, and recording nothing for one revoked for another reason or gone.
`mcp-oauth:prune-revoked` keeps every product grant revoked since the oldest
row's `created_at`. A row
without `grant_id` and `user_identifier` is a client's revocation lock: a
revoke of a client without metadata locks it instead of the `oauth_clients`
row, which an account erasure reads with shared locks after it locked the
product grant. Erasure and export cover the operation rows of the person's
grants, in the binding's tenant when scoped.

| Column | Type | Null | Default | Index |
| --- | --- | --- | --- | --- |
| `id` | uuid | no | — | PK: the current claim (UUIDv7), or the client id for a lock row |
| `client_id` | uuid | no | — | |
| `grant_id` | uuid | yes | null | unique: one operation per grant; null for a lock row |
| `user_identifier` | string(64), binary collation | yes | null | index; the grant's user, null for a lock row |
| `reason` | string(32) | yes | null | `user`, `expired`, `admin_grant`, `signed_out_everywhere`, `two_factor_reset`, `two_factor_disabled` or `sessions_revoked`; null for a lock row |
| `leased_until` | dateTime | yes | null | index, UTC; the claim's lease; null for a lock row |
| `created_at` | dateTime | no | — | index, UTC; kept through every claim |
| `schema_version` | unsignedSmallInteger | no | 1 | — |

## `oauth_signing_keys` (package)

One issuer-wide row on `passport.connection`. Laravel's encrypter protects the
RSA signing key and any overlapping public key. The revision allows simultaneous
rotation commands to compare and swap. No keys are stored in the token tables.

| Column | Type | Purpose |
| --- | --- | --- |
| `id` | varchar(16) | Fixed primary key for the issuer's signing ring |
| `revision` | uuid | Unique version used when rotating |
| `ciphertext` | text | Authenticated key ring encrypted with Laravel's application key |
| `schema_version` | unsignedSmallInteger | Required, defaults to 1 |
| `created_at` | dateTime | Provisioning in UTC, nullable for key rings installed before this column |
| `updated_at` | dateTime | Provisioning or most recent rotation in UTC, nullable until the first write of a legacy key ring |

## Passport token binding

The host application adds these columns in its own migration. Run it after
Passport creates `oauth_access_tokens`, on the same connection. Make the
binding column's type match the referenced product grant key.

Run `php artisan vendor:publish --tag=mcp-oauth-binding-stub`
to copy the bigint and UUID examples to `database/stubs/mcp-oauth`. Copy the
matching blueprint statements into the host migration, and adjust the column
and target table to match the host's `grant_binding_column` setting and grant
storage. Adopters keeping an older product-specific column set
`grant_binding_column` to its name.

| Column | Type | Notes |
| --- | --- | --- |
| `{grant_binding_column}` (default `grant_binding_id`) | `foreignId` or `foreignUuid` | Nullable and indexed. The product supplies its FK target and delete behaviour. |
| `audience` | string(512), nullable | Exact resource identifier at mint time |

Products that register additional protected resources also store
`resource_scopes` (JSON) on their grant table. The map copies the approved
canonical resource identifiers and their wire scopes. Return it in
`GrantRecordData::resourceScopes` on every read and preserve the pairs for the
lifetime of the grant. A grant for the default MCP resource may omit the map.

Per-install stores persist the selected `organisation_id` (nullable UUID),
the `install_id` (UUIDv4), the UTC consent time, and the algorithm-tagged
thumbprint in a `string(128)` column such as `companion_jkt`. The grant
adapter receives the value as `sha256:<base64url>`. They keep one active grant per
`(client_id, user_identifier, organisation_id, install_id)`, including the
single-tenant case where the organisation is null.

## Passport base tables

Publish Passport’s own `passport-migrations` tag unchanged
(`oauth_auth_codes`, `oauth_access_tokens`, `oauth_refresh_tokens`,
`oauth_clients`). Device codes may be omitted (device grant off).

`oauth_access_tokens` and `oauth_auth_codes` need an index that starts with
`client_id`: blocking, deleting and purging a client look its rows up by it.
The package migration `add_client_id_indexes_to_passport_token_tables` adds it
to an existing install and skips a table that already has one. A new install
publishes Passport's migrations with a later date, so add
`$table->index('client_id')` for `oauth_auth_codes` in the host migration that
adds the binding columns. The published blueprint already adds it to
`oauth_access_tokens`. `mcp-oauth:check` fails while either index is missing.
