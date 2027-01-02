<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/header-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/header-light.svg">
    <img alt="laravel-mcp-oauth: OAuth for laravel/mcp endpoints" src=".github/assets/header-light.svg" width="100%">
  </picture>
</p>

# qiick/laravel-mcp-oauth

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/qiick-io/laravel-mcp-oauth/badge)](https://scorecard.dev/viewer/?uri=github.com/qiick-io/laravel-mcp-oauth)
[![Packagist](https://img.shields.io/packagist/v/qiick/laravel-mcp-oauth?include_prereleases)](https://packagist.org/packages/qiick/laravel-mcp-oauth)

PHPStan at `max` and the existing CI checks cover PHP. CodeQL covers GitHub Actions and JavaScript/TypeScript.

> **Pre-release.** Public API may still change before `1.0.0`. Until then install with the RC stability flag. See [CHANGELOG.md](./CHANGELOG.md).

OAuth authorization server for laravel/mcp endpoints in qiick Laravel products.

## What it is / who it is for / not for

**What it is.** An OAuth authorization server for `laravel/mcp` endpoints: consent, governed dynamic client registration, redirect URI rules, refresh-token family revocation, RFC 6750 errors, fail-closed Passport keys, and `/mcp` Bearer authentication — built on Passport and `laravel/mcp`.

**Who it is for.** qiick Laravel products that expose MCP tools and need OAuth in front of those endpoints.

**Who it is not for.** Not a general-purpose OpenID Connect provider (that is Signaculum). Not the MCP protocol itself, and not an OIDC *client* (that is `qiick/laravel-oidc`).

See the [public API](docs/public-api.md) and [security checklist](docs/security-checklist.md) for the package contracts.

## Status

The first 1.0 release candidate freezes the package's create migrations.
Published betas used disposable schemas and pre-release contracts. Follow
[the upgrade instructions](./UPGRADING.md) before moving from a beta.

## Requirements

- PHP `^8.4` with `ext-intl` and `ext-openssl`
- illuminate/console, contracts, database, http, routing, support
  `^12.41.1 \|\| ^13.0` (never `laravel/framework`)
- `laravel/passport ^13.12`, `laravel/mcp ^1.2`, `league/uri ^7.8`
- `qiick/laravel-outbound ^1.0.0-rc.6` and `qiick/laravel-access ^1.0.0-rc.9`.
  Apply Access's principal and resource grant migrations, and Spatie's permission tables before
  them, ahead of the OAuth binding migration. Access loads its principal migration itself.
  It loads the resource grant migration, or publishes it with
  `php artisan vendor:publish --tag=access-resource-migrations`, only while
  `access.resource_grants.enabled` is `true`. Access ships it `false`, because it also
  needs Access's resource grant bindings. Without them, copy the file in
  `vendor/qiick/laravel-access/database/migrations/resources` into `database/migrations`.
  `mcp-oauth:check` verifies the required live schema.
- An integer user key and one default database connection shared by Passport,
  MCP OAuth and Laravel Access. Use PostgreSQL 14+, MySQL 8.4+, MariaDB
  10.11+ or SQLite for evaluation and tests.
- Package dates are persisted in UTC regardless of `app.timezone`. The
  exporter interprets stock Passport date columns in the host's PHP time
  zone, then renders those instants in UTC.
- One private application cache store shared by every web replica, with
  atomic `add` and locks (database or Redis), written only by the application.
  Pending consent requests (`mcp-oauth:v1:pending-authorization:*`, encrypted),
  consent claims and client metadata live there; the `array` store
  and per-replica `file` stores refuse consent decisions with 403. Any session
  driver works, `cookie` included: the session holds only Passport's form token.
- Optional: `inertiajs/inertia-laravel ^3.0` (default `ConsentViewContract`)

## Install

Use these commands after the release candidate is published.

```bash
composer require 'qiick/laravel-mcp-oauth:^1.0@rc' 'qiick/laravel-access:^1.0@rc' 'qiick/laravel-outbound:^1.0@rc'
php artisan vendor:publish --tag=mcp-oauth-config
php artisan vendor:publish --tag=passport-migrations
```

The first command installs the packages, but Composer's `package:discover` step
fails until the app is wired for Access: bind its five contracts
(`ActorResolverContract`, `RoleCatalogContract`, `TwoFactorPolicyContract`,
`TwoFactorResponderContract`, `AuthorizationResponderContract`) and set
`permission.register_permission_check_method` to `false` and
`permission.events_enabled` to `true`. Then run `php artisan package:discover`
and the two publish commands.

If your app pins Access or Outbound to 0.x, update those Composer constraints
before installing the release candidate. While a dependency has only an RC,
opt into that dependency with `^1.0@rc` in the app's root Composer requirements.

The package auto-loads its own migrations. Before running `php artisan migrate`, add a migration in the host app for
[the Passport token binding columns](./docs/reference-schema.md#passport-token-binding).
Order it after Passport creates `oauth_access_tokens` and use the key type of
the product's grant table.
`php artisan vendor:publish --tag=mcp-oauth-binding-stub` copies examples for
both key types into `database/stubs/mcp-oauth`. They are Blueprint callbacks to
copy into that migration, not migrations. They already index `client_id` on
`oauth_access_tokens`. In the same migration, index `client_id` on
`oauth_auth_codes` too. Run
`php artisan mcp-oauth:check` after migrating and wiring the host adapters.

The service provider is auto-discovered. Products implement the contracts
(`AdminSwitchContract`, `GrantStoreContract`, `ConsentProviderContract`, …), call
`McpOAuthRoutes::register()` from their MCP routes file, and bind
`AdminSwitchContract` to the product's admin setting. A product that ships MCP
enabled sets `mcp_enabled` to its MCP flag and returns `true` from the binding
when no administrator choice is stored. OAuth is then ready by default. An
administrator can turn it off in the UI. An unreadable setting or an unbound
switch keeps OAuth off. The package reads the binding on every request and
manages signing keys on the application's database when no external keys are
configured. Until the product sets `mcp_enabled`, the package stays inert.

`McpOAuthRoutes::register()` serves DCR, authorize, token, revocation (RFC 7009)
and the RFC 8414 / RFC 9728 discovery documents. Do not also call
`Mcp::oauthRoutes()`: its documents are built from the request `Host` and sit
outside the off-gate, and its `oauth/register` would replace the package's.
With OAuth on, boot (or, with `route:cache`, the first request) fails while
any of its routes is mounted, and
`mcp-oauth:check` lists them.

Browser-based MCP clients (the MCP inspector, for example) call these endpoints
cross-origin. The package sets no CORS headers itself: add the paths to the
product's `config/cors.php`, where Laravel's `HandleCors` answers the preflight
before routing:

```php
'paths' => ['api/*', '.well-known/*', 'oauth/register', 'oauth/token', 'oauth/revoke', 'oauth/jwks', 'mcp'],
```

`mcp` is the MCP endpoint itself (`mcp-oauth.mcp_path`): a browser client
calls it cross-origin with the token it got.

Mount the package's Bearer authentication and challenge on the product's `/mcp` route. It
replaces the product's own `/mcp` authentication middleware and sits
before its throttle; the challenge replaces laravel/mcp's
`AddWwwAuthenticateHeader`, which would overwrite the RFC 6750 error code:

```php
Mcp::web('/mcp', ProductServer::class)
    ->withoutMiddleware(AddWwwAuthenticateHeader::class)
    ->middleware([McpChallengeMiddleware::class, McpBearerAuthenticationMiddleware::class, 'throttle:mcp']);
```

The Bearer authentication takes an API key through the product's `ApiKeyAuthenticatorContract` and an OAuth
access token through `AccessTokenAuthenticator` (the RFC 9068 `typ`, `iss`
and `aud`, then audience, client, blocked
hosts, bound grant, `mcp:use`, then the product's `GrantAuthorizerContract`, on every
call), binds either through `McpCredentialBinderContract`, and answers 429 to an address
that reached `mcp_auth_failures_per_minute` 401 or 403 responses within a minute,
including 403s from the product. Callers sharing an address share the brake,
and 429 applies before the next credential is read. Configure Laravel's
trusted proxies so the brake uses the caller's address. With OAuth off it behaves as
before the package: every Bearer is an API key, and a 401 says
`Bearer realm="mcp", error="invalid_token"`. With OAuth on, every 401 and 403
points at the protected resource metadata built from `APP_URL`.

Access tokens issued to the clients the package registers follow RFC 9068:
header `typ` `at+jwt`, and the claims `iss` (`APP_URL`), `aud` (the MCP
resource, or the registered resource the token was issued for), `sub`,
`client_id` (the identifier the client uses: its metadata document URL for
CIMD and Companion clients, else its UUID), `iat`, `exp`, `jti` and `scope`
(space-separated). `/mcp` refuses a token missing any of them or carrying
them with another JSON type (`exp` and `iat` must be numbers). League's
`scopes` list stays because its validator reads it. `sub` is a pseudonym, an
HMAC-SHA256 of the Passport user identifier under `APP_KEY`, so the token
never shows the product's internal user key; nothing reads it back, and it
changes when `APP_KEY` changes. Tokens of the product's own Passport clients
keep Passport's claims. Passport's own resource server (the `api` guard and
Passport's middleware) refuses every token of a client the package
registered, including tokens issued before this format, with MCP OAuth on or
off, and every token whose `jti` is not a string or whose `aud` is not a
string or a list of strings, or that is not sent as `Bearer <token>`. It looks
up the token's client on every request, as the database resolves the table
(PostgreSQL `search_path` included). Only a missing package table counts as
"no MCP tokens"; any other database error fails the request. MCP tokens
work only on `/mcp`, through `AccessTokenAuthenticator`.

The product's settings page switches OAuth on and off through
`SwitchMcpOAuthAction`, which refuses to switch on (with a reason to show)
while OAuth could not serve, and dispatches `McpOAuthEnabledEvent` or
`McpOAuthDisabledEvent`. The product keeps its own store behind `AdminSwitchContract`, and
every write to that store must go through the action (behind the product's
admin permission and CSRF). Disabling blocks new authorizations, token exchanges
and existing OAuth credentials on their next use. Unexpired credentials can
work again when the setting is re-enabled. Revoke a grant to terminate its
credentials permanently.

```php
try {
    $switchMcpOAuth->execute($request->boolean('enabled'), $request->user(), fn (bool $isEnabled) => $settings->setMcpOAuth($isEnabled));
} catch (McpOAuthCannotBeEnabledException $exception) {
    return back()->withErrors(['enabled' => $exception->getMessage()]);
}
```

Mount the admin backend for MCP clients and blocked hosts inside the
product's own admin group, naming the permission middleware every route
needs. The routes stay up while OAuth is off, so an admin can still clean up:

```php
Route::middleware(['web', 'auth'])->prefix('admin')->group(
    fn () => McpOAuthAdminRoutes::register('permission:can-manage-mcp-clients'),
);
```

These routes act on the whole instance: they list every registered client and
block clients and redirect hosts for everyone. Their only authorization is the
middleware you name, so name an instance-level permission. In a product with
organisations, never use one that an organisation admin holds.

| Route | Does |
| --- | --- |
| `GET mcp-oauth-clients` | JSON: the package's clients (50 a page) and the blocked hosts |
| `POST mcp-oauth-clients/{client}/block` | revokes the client, its grants, tokens and codes |
| `POST mcp-oauth-clients/bulk-block` | the same for 1 to 100 distinct client UUIDs |
| `POST mcp-oauth-clients/prune-unused` | runs the unused-client prune now; JSON `prunedClientCount` |
| `POST mcp-oauth-clients/blocked-hosts` | blocks a host (`match_mode` `exact` or, by default, with its subdomains) and every client that redirects there; a host already blocked keeps its first mode and reason. Loopback, a bare top-level domain with its subdomains and the server's own host answer 422 on `is_confirmed`, with the number of active clients the block would revoke, until the request sends `is_confirmed` as true |
| `DELETE mcp-oauth-clients/blocked-hosts/{id}` | lifts a block; blocked clients stay revoked |

Writes answer 204 to a JSON call (the prune 200, with `prunedClientCount`) and
redirect back for a form or Inertia post.
Only clients the package registered are listed or blocked, never the product's
own Passport clients.

Mount Connected apps, where a signed-in user lists the MCP clients they
authorised and revokes one, inside the product's authenticated group. Like the
admin routes, they stay up while OAuth is off:

```php
Route::middleware(['web', 'auth'])->group(fn () => McpOAuthSettingsRoutes::register());
```

`GET settings/connected-apps` answers JSON (`connectedApps`: grant id, client,
scopes, display, dates); `DELETE settings/connected-apps/{grant}` revokes the
grant and every token bound to it, answering 204 to a JSON call and
redirecting back otherwise. A grant that is not the user's own active one is a
404.

The package schedules its retention jobs itself once `mcp_enabled` is set,
on one server and never overlapping. On more than one server, the single-server
lock needs a cache store every server shares (database, Redis, Memcached,
DynamoDB); with a local store each server runs the jobs.

- `mcp-oauth:prune-revoked` deletes the clients the package registered and
  revoked more than `revoked_retention_days` (90) ago, reading them 100 at a
  time and deleting each with its tokens and codes; the consent records whose
  own `retention_until` has passed, 100 at a time, each delete checking the
  deadline again; and the product's grants through
  `GrantStoreContract::purgeRevokedBefore()`, which batches as the product chooses and
  may keep rows under a legal hold. Package grant revocations set the consent
  deadline immediately. The daily purge checks each distinct grant with open
  approvals and uses the product's recorded revocation time when available.
  A grant store implementing `BatchGrantLookupContract` can check up to 1,000
  grants in one call. Other stores receive one `find()` call per distinct grant.
- `mcp-oauth:prune-unused-clients` deletes the DCR clients nobody authorised
  within `unused_client_retention_hours` (24), reading 100 at a time and
  deleting one client at a time. It also deletes the metadata rows of
  Passport clients deleted outside the package: there is no foreign key to
  `oauth_clients`, because Laravel re-dates a published Passport migration
  so it runs after this package's, and this cleanup is the cascade instead.
  That cleanup never deletes an `oauth_clients` row: it deletes the metadata
  only while `oauth_clients` has no row with that id (checked in the same
  statement), then every Passport code and access token whose client row is
  gone, registered or not, then every refresh token whose access token is
  gone. It reads Passport's tables past any global scope on their models, walks
  them by primary key 1,000 rows at a time and commits each page on its own,
  whatever the number of rows.
- `mcp-oauth:prune-auth-code-exchanges` walks the exchange rows one at a time.
- `mcp-oauth:complete-revocations` completes the Connected apps revokes whose
  request failed or stopped (an audit sink down, say), once the operation's
  five-minute lease ran out: it claims the operation, revokes the grant if it
  is still active, retires the binding, revokes the tokens and codes, records
  the one audit entry and dispatches the event. A grant another path revoked
  or erased gets no entry. It exits 1 while one still fails, and
  `mcp-oauth:prune-revoked` keeps every grant revoked since the oldest open
  operation.

Every prune command takes `--dry-run`.
`mcp-oauth:check` reports whether OAuth is on and ready. It exits 1 when OAuth
is on but not ready, and on a schema problem even while OAuth is off, unless no
package table exists yet. The schedule the package registers:

```php
Schedule::command('mcp-oauth:prune-unused-clients')->hourly()->onOneServer()->withoutOverlapping();
Schedule::command('mcp-oauth:prune-revoked')->daily()->onOneServer()->withoutOverlapping();
Schedule::command('mcp-oauth:prune-auth-code-exchanges')->daily()->onOneServer()->withoutOverlapping();
Schedule::command('mcp-oauth:complete-revocations')->everyFiveMinutes()->onOneServer()->withoutOverlapping();
```

To schedule them differently, set `MCP_OAUTH_RETENTION_SCHEDULE=false` (then
`php artisan config:cache` if you cache config) and add your own lines; a value
that is not a boolean stops the boot.

Behind a reverse proxy, configure Laravel's
[trusted proxies](https://laravel.com/docs/12.x/requests#configuring-trusted-proxies)
to trust only your proxy infrastructure. The package uses the resulting
caller address for throttles and consent evidence. On read/write split
connections, enable [sticky reads](https://laravel.com/docs/12.x/database#the-sticky-option)
so the host's ordinary reads see writes in the same request. Authorization
and consent, token exchange and refresh, credential binding checks and
revocation selection use the primary.
Product grant adapters must also read current grant state from the primary.

In an application with Laravel Boost, run `php artisan boost:install` and select the package when prompted to install its [guidelines](resources/boost/guidelines/core.blade.php) and [skill](resources/boost/skills/qiick-mcp-oauth-add-resource/SKILL.md).

## Personal data erasure

Resolve `Qiick\McpOAuth\Erasure\McpOAuthEraser` from the container and call
`erase($userId, $userPublicId, $mode, $publicIds, $identifiers)` from the
product's erasure orchestrator after it locks out the person and revokes their
product-owned grants. Run this before deleting the user so credential rows
and replay records can still be found. Pass `McpOAuthEraser::DELETE` or
`McpOAuthEraser::ANONYMISE` for `$mode`.

Both modes remove the person's code exchanges and all of their Passport auth
codes, access tokens and refresh tokens of existing clients, forget their
pending consent requests in the cache after commit (`cache:pending-authorization`;
an organisation-scoped run keeps them as `outside_organisation_scope`; a write
already in flight can store one more entry, encrypted, unused once the user row
is gone and expired within ten minutes), registered by the package or not (a client whose
`oauth_client_metadata` row was lost looks exactly like the product's own).
They unlink the author of each affected redirect-host block and erase its
notes while keeping the block active. Consent decisions remain as evidence
with identifying fields scrubbed until `retention_until`.

A Passport user key names a person only within one Laravel user provider:
`mcp-oauth.subject_provider` (`MCP_OAUTH_SUBJECT_PROVIDER`), or when it is
null `auth.guards.api.provider`, the provider Passport gives a client without
one. Export and erasure do not guess: they throw
`AmbiguousSubjectAttributionException` before touching anything when no
subject provider is configured, when a Passport client serves another
provider (names are compared byte for byte, whatever the column collation),
or when a client without a provider exists and more than one user provider
is configured. `mcp-oauth:check` reports the same problems with their fix.
Every subject query also requires the client's provider itself, read on the
primary in the same transaction as the check, so a client added meanwhile
cannot slip in.

Operator contract: no Passport row records which provider a providerless
client's tokens were issued under. Before changing the user provider that
providerless clients serve (renaming the `api` guard's provider, or replacing
one provider with another), revoke or prune their existing Passport tokens
and codes: export and erasure would otherwise attribute them to the new
provider's people. Restoring a deleted Passport client under its old id is
not supported either: the prune may already be deleting its credentials.

A credential whose client row is gone names no provider, so export and
erasure attribute it to no one. `mcp-oauth:prune-unused-clients` deletes every
such code and access token, registered or not; run it before an erasure if
those must be gone too. A refresh token whose access token is gone, as
Passport's `passport:purge --expired` leaves one (it deletes expired access tokens
first), holds no user key either: export and erasure leave it out, and the
same prune deletes it. An erasure therefore only locks and counts the
person's own rows: it reads their keys without a lock and writes row by row.
After the commit it repeats the pass once, in its own transaction, for a token
issued while it was starting.

Inside a transaction of your own, that second pass runs after your commit. If it
fails, it throws a `RuntimeException` out of your `DB::transaction()` call, or
out of `erase()` without one, when everything before it is already committed:
nothing is rolled back. Laravel then skips the after-commit callbacks still
waiting on that transaction, such as jobs dispatched with `afterCommit()` after
the erasure, and `SubjectErasedEvent` is not dispatched. Catch it outside the
transaction, call `erase()` again with the same arguments, and run again what
those callbacks do. Keep the person's identifiers until the erasure has succeeded.

Schedule `passport:purge --expired --hours=720` at the default 30-day refresh
token lifetime. Set `--hours` to at least 24 times the longest refresh token
lifetime in days still in use, including any previous setting whose tokens
remain live. Refresh-token reuse detection needs both the rotated refresh token
and its access-token row until the refresh token expires. Bare
`passport:purge`, `--revoked`, and the default 168-hour expiration window can
delete this evidence early.

An open consent record starts its configured retention period at erasure.
The scheduled `mcp-oauth:prune-revoked` job still removes expired evidence.

The package requires its erasure stores to share a database connection so
all writes can roll back together. Supply `organisationId` to erase that
person's verified grant bindings, consent and code snapshots, and associated
Passport credentials in one tenant. Unscoped Passport credentials, detached
refresh tokens and the instance-wide blocklist are outside a scoped run.
Use `dryRun: true` to preview the counts. A real run dispatches
`Qiick\McpOAuth\Events\SubjectErasedEvent` after commit with the counts-only
`ErasureReport`. After commit a second pass also erases rows that a concurrent
refresh committed meanwhile; the event counts both passes. Called inside your
own transaction, `erase()` returns before that commit, so its returned report
holds the first pass only. The product owns the user row, grants and sessions.

## Personal data export

Resolve `Qiick\McpOAuth\Export\McpOAuthExporter` from the container and call
`export($userId, $userPublicId, $publicIds, $organisationId)` from the product's export
orchestrator (GDPR Art. 15 and 20, fleet F37). It reads exactly the rows the
eraser would change, writes nothing, and returns one entry per store:

```php
['oauth_consent_records' => ['basis' => 'observed', 'rows' => [[...], ...]], ...]
```

Every store has `basis` `observed`: consent rows mix the person's decision
with the observed IP address, user agent and request id, so none is wholly
`provided` (the fleet's conservative floor), and the other stores are
observed. Records about the person are
exported in full; a host block the person only authored is a reference
(`public_id`, `action`, `created_at`), without the host or its notes. Rows
hold scalars only: JSON columns as their JSON text, instants as RFC 3339 UTC.
Every Passport credential of the person of an existing client is exported;
`client_registered` is false where the client has no metadata row.
Credential ids (code, token and refresh token ids), internal user keys and the
grant binding column are left out. On MySQL and MariaDB a Passport user key
is matched after converting the column to utf8mb4 and comparing it byte for
byte, so the database connection must use utf8mb4 (Laravel's default). Pass
the person's matching internal and
public user keys and only grant UUIDs you verified as theirs: a row that names
another owner is never exported for a grant id, but an unlinked row is. Both
export and erasure accept an optional `organisationId` to scope the request.

## Keys, digests and rotation

- **Client identifier digests.** `metadata_document_url_digest` carries its
  format (`sha256:<hex>`). It is a lookup key, not a secret: no key or pepper
  is involved and nothing needs rotating. Rows in a format the package does
  not know are never matched.
- **Passport token encryption.** When the product wires this package, League
  encrypts authorization codes and refresh tokens with a Defuse key derived
  from Laravel's decoded, current `APP_KEY`. It uses HKDF-SHA-256 with a
  32-byte output, the default salt, and the domain-separation label
  `qiick/laravel-mcp-oauth:token-encryption:v1`. Use a key generated by
  `php artisan key:generate`. Deploying the new default or rotating `APP_KEY`
  invalidates outstanding codes and refresh tokens even with
  `APP_PREVIOUS_KEYS`. Clients start authorization again. An explicit
  `Passport::encryptTokensUsing()` string keeps the existing password-based
  path at the same cost. A callback that returns the same token secret across
  app-key rotation keeps outstanding codes and refresh tokens readable.
  [Upgrade and rollout instructions](UPGRADING.md#passport-token-encryption).
- **Client secrets.** Clients registered by the package are public and have
  none. A confidential client the product provisions has a Passport secret
  hashed by Laravel's hasher (bcrypt or Argon2, with the algorithm in the
  stored string); `mcp-oauth`'s revocation endpoint verifies it with the same
  hasher. Changing the hashing driver needs a rehash plan or new secrets.
- **Managed Passport signing keys.** With no configured Passport key files or
  environment values, OAuth provisions a shared RSA key at first use or during
  `php artisan mcp-oauth:check`. The package stores the signing key encrypted
  with Laravel's `APP_KEY` on `passport.connection`. All replicas must share
  the database and app encryption keys. After an app-key change, retain the
  old value in `APP_PREVIOUS_KEYS` until the signing ring has been re-encrypted.
  Run `php artisan mcp-oauth:rotate-keys` to sign with a new key and encrypt the
  ring with the current app key. `jwks_uri` publishes the current key plus the
  previous public key for 24 hours, the maximum supported token lifetime.
  The command waits for that overlap to finish before rotating again.
- **External Passport keys.** Existing environment keys and files take
  precedence, in that order. Replace an external RSA pair together and restart
  workers that hold Passport servers. Issued access tokens stop verifying and
  clients refresh once. A partial external configuration fails closed.
- **Companion key thumbprints.** The wire parameter carries an RFC 7638
  SHA-256 thumbprint. The grant adapter receives it as `sha256:<base64url>`
  for algorithm-tagged storage.

## Threat model (short)

| Threat | Mitigation |
| --- | --- |
| Public DCR flood / phishing | Address-based limits, a daily registration quota, global cap, retention, admin block and the admin setting that turns OAuth off |
| Shared proxy addresses | Trust only your reverse proxies so address-based limits and consent evidence use the caller address |
| Hostile redirect hosts | League URI only; ASCII hosts; UTS #46; exact/subdomain block |
| Host-header discovery poisoning | Issuer and resource from `APP_URL` only |
| Refresh-token theft / races | Rotation always on, even with `Passport::$revokeRefreshTokenAfterUse = false` (MCP clients are public, RFC 9700 §2.2.2), and `mcp-oauth:check` fails on that setting while the product MCP flag is set; atomic rotation in one transaction, so a refresh that failed can be retried; family + grant revocation on reuse; live binding required |
| Code replay | One-shot codes; a replay revokes the grant and every token issued with it |
| A token used after revocation | `/mcp` re-checks token, audience, client, blocked hosts and bound grant on every call; nothing cached |
| Credential guessing at `/mcp` | Per-address failure brake (429 before the credential is read). Clients behind one shared address (carrier NAT, a corporate egress) share the counter: raise `mcp_auth_failures_per_minute` or throttle sharper at the edge |
| Missing Passport keys | 503 `temporarily_unavailable`; switch refuses to turn on |
| Cache store down | 503 `temporarily_unavailable` on register, authorize, token, revoke and `/mcp`, API keys included: no request passes without its limiter |
| Database failure during a token request | 503 `temporarily_unavailable` on token; a refresh is rolled back whole and its token still works |

See the [security checklist](docs/security-checklist.md) for tested controls.

## Public API (contracts and data)

Products implement `Qiick\McpOAuth\Contracts\*` (`AdminSwitchContract`, `GrantStoreContract`,
`ConsentProviderContract`, `GrantCeilingContract`, `GrantAuthorizerContract`, `ApiKeyAuthenticatorContract`, `McpCredentialBinderContract`,
the `@api` DTOs under `Qiick\McpOAuth\Data` and events under
`Qiick\McpOAuth\Events`. Package records use UUIDs. CIMD clients use their
document URL as the OAuth wire identifier.

## Additional protected resources

Register each product resource with `McpOAuthServer::registerResource()`
before registering the OAuth routes or resolving Passport's authorization
server. A definition pairs a canonical URL under `APP_URL` with one wire
scope unique to the audience and a list of server-assigned client classes. Each resource has its
own RFC 9728 metadata document under `/.well-known/oauth-protected-resource/`.
The existing `/mcp` configuration works without a definition.

An authorization request may repeat `resource` to ask for several
audiences. The user sees each audience at consent. The product's
`GrantStoreContract` copies `ConsentDecisionData::resourceScopes` to the grant and
returns the same immutable pairs in `GrantRecordData::resourceScopes` on reads.
`POST /oauth/token` takes exactly one resource on both the code exchange
and refresh. A grant may refresh into another approved audience. Rotation
retires the selected audience's previous access token, and reuse still
revokes the whole family.

For an additional endpoint, pass its exact registered identifier and
the server-selected operation to `AccessTokenAuthenticator::authenticate()`.
It verifies the audience, wire scope and current client ownership before
passing the operation to the product's `GrantAuthorizerContract`. The authorizer
applies the live Access perimeter for that operation.

## Config

Publishable `config/mcp-oauth.php` (tag `mcp-oauth-config`). Env prefix
`MCP_OAUTH_*`. Dynamic clients use the redirect policy from
`laravel/mcp`’s `mcp.redirect_domains` and `mcp.custom_schemes`. Issuer is
always `APP_URL`.

### Client ID Metadata Documents

Client ID Metadata Documents (CIMD) are on by default once the product is
ready. The authorization server then advertises
`client_id_metadata_document_supported: true` and accepts public HTTPS
`client_id` URLs at authorize, token and revocation.
The document's `client_id` must match the URL byte for byte. The URL needs a
non-root path without dot segments. The package resolves it to a Passport UUID internally and
requires an exact registered callback for CIMD authorization and code exchange,
except that an HTTP loopback callback may use any port at authorization
(RFC 8252 §7.3); the code exchange stays bound to the exact URI, port included.
Only public clients using authorization code with PKCE are supported. A
document may omit its authentication method or declare `none`.

Bind `ClientMetadataDocumentSwitchContract` to the product's admin UI setting.
Its default value is enabled. Once the consent page renders
`client.metadataDocumentHost` alongside the client name, callback host and
loopback warning, set `cimd.consent_displays_metadata_document_host` to `true`
in the product configuration. Until both prerequisites are in place, the
server omits the discovery flag and refuses fetched clients. Run
`php artisan mcp-oauth:check` to see which prerequisite is missing.
See the [consent page interface](docs/consent-page.md).

Switching CIMD off suspends fetched clients and their existing credentials.
An unexpired refresh token can be used again after re-enabling, subject to
normal validation. To revoke credentials during an incident, switch CIMD off,
let in-flight requests finish, and run `php artisan mcp-oauth:revoke-cimd-clients`
on the instance. The command refuses while CIMD is on. Keep the
setting off during the sweep. The command revokes existing grants, access
tokens, refresh tokens and authorization codes for fetched CIMD clients.
It preserves their registrations so clients can authorize again after
re-enabling. DCR and shipped Companion clients continue to work.

Dynamic Client Registration (RFC 7591) is deprecated in
[MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#overview).
The package keeps `/oauth/register` and existing registrations for
compatibility. New public clients should use CIMD.

CIMD uses an isolated Outbound transport with HTTPS, pinned public DNS answers,
JSON responses, no redirects, and the timeout and byte ceilings in `cimd.*`. Document
freshness is bounded by `cache_min_seconds` and `cache_max_seconds`.
`max-age=0`, `no-cache` and `no-store` all use the minimum interval before the
next fetch. `no-store` retains only the validated fields needed for the client
registration. It keeps neither the cached document nor its ETag. A 304 renews
a previously validated entry. Fetch failures are remembered for the minimum
interval using a status under the URL's digest in the application's cache.
Use a shared cache for multiple servers to apply the same limit across them.

An unavailable client document returns 503 and preserves the last good entry.
It cannot be used for an authorization or token request until revalidated.
Invalid documents return `invalid_client` locally. Terminal failures and
changes to callbacks or grant types revoke the client's issued credentials.

Applications using Outbound solely for CIMD can add `qiick/laravel-outbound`
to their own Composer `extra.laravel.dont-discover` list to omit its webhook
provider, migrations and scheduled jobs. The CIMD transport uses the library
factory directly.

### Pre-registered Companion clients

The product or Companion service provider supplies the shipped identity during
boot. Pass the claimed HTTPS callback URLs from the mobile build to
`McpOAuthServer::registerCompanionClient()`.

```php
use Qiick\McpOAuth\Data\CompanionClientDefinitionData;
use Qiick\McpOAuth\McpOAuthServer;

app(McpOAuthServer::class)->registerCompanionClient(new CompanionClientDefinitionData(
    identifier: 'https://companion.qiick.io/oauth/client-metadata.json',
    name: 'qiick Companion',
    redirectUris: ['https://companion.qiick.io/oauth/callback'],
    operatorName: 'qiick',
));
```

Bind an `InstallationGrantStoreContract`, and bind `CompanionSwitchContract` to an
audited admin setting (unbound, `companion.enabled` stays off) to enable the client. The reservation holds
regardless of this setting or the live CIMD switch. The definition validates
the identifier and HTTPS callback list when constructed. The shipped list
authorizes exact callbacks for this identity, subject to the instance's host
blocklist. Run `mcp-oauth:check` to check the enabled definition before deploy.
The consent page identifies the operator. The authorization server advertises
RFC 9207 support and every redirect with an authorization result includes the
issuer as `iss`.

## Testing

```bash
node tests/Erasure/run.mjs
composer test
composer lint
composer analyse
node --test scripts/mutation-inventory.test.mjs
bash scripts/mutate-per-class.sh   # per-source mutation score ≥ 95
node --test scripts/mutation-declarations.test.mjs
php scripts/mutate-declarations.php
```

[docs/security-checklist.md](./docs/security-checklist.md) maps every design scenario
(S1–S81) to the tests that prove it, and lists what is still open.

The mutation gate derives its targets from `src/`, including erasure and
the shipped test fakes. Pest enforces 95% per source path with executable
mutants. PHP declaration initializers with a reasoned directive are linted
and mutated in an isolated copy. The contract tests must detect every one.
The required CI aggregate includes both runs. See the
[declaration mutation decision](docs/decisions/2026-11-28-declaration-mutation-gate.md).
Release-preparation changes to the changelog run the full gate on the PR head.

CI runs the PHP 8.4/8.5 × Laravel 12/13 × lowest/stable matrix, Pint,
PHPStan max, Pest, Composer validation and audit, real HTTP tests, and qiick
standards drift against the App UI ref pinned in `qiick-standards.json`.
The fleet erasure suite runs on SQLite, MySQL, MariaDB and PostgreSQL 17 and
18. The PostgreSQL provider comparison test uses the ICU collations in the
official PostgreSQL images pulled through `mirror.gcr.io`.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](./SECURITY.md).
Its [supported versions](./SECURITY.md#supported-versions) section is the
support policy: which lines get fixes, and for how long.

## License

[MIT](./LICENSE)
