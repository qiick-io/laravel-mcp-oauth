# Upgrading

The first release candidate, `1.0.0-rc.1`, freezes the package's
`create_…` migrations. Later schema changes use new migrations. Published
betas used disposable schemas and could change the public API. From
`1.0.0` on, the API follows Semantic Versioning and the deprecation policy.

## 1.0.0-rc.15

From `1.0.0-rc.14`, run:

```bash
composer require qiick/laravel-mcp-oauth:1.0.0-rc.15 --with-all-dependencies
php artisan mcp-oauth:check
```

Rebuild the config and route caches and restart long-lived workers after
deploying. No migrations or configuration changes are required.

This release keeps credentials out of diagnostics. Check the behaviour
changes below against custom consent views, exception reporting, audit sinks
and tests that use the package fakes.

### Custom consent views

Build the consent page props explicitly and read `$page->authToken` for the
form's `auth_token` value. The default Inertia view already does this.
Direct access to the public readonly property remains available.

`ConsentPageData` now implements `JsonSerializable`:

- `json_encode($page)` returns `client`, `options`, `advanced`,
  `resourceScopes`, `isInstallationPairing`, `requestedProductScopes` and
  `isApprovalStepUpRequired`. It omits `authToken`, so props built by
  encoding the whole object no longer carry the form token.
- `serialize($page)` throws a `LogicException`. Do not put a live consent
  page in the session, the cache or a queued job.
- `var_dump()`, `print_r()`, `dump()` and `dd()` show the JSON shape without
  the token.

Treat `var_export()`, array casts, `get_object_vars()` and reflection on the
object as sensitive: they still expose the public property.

### Exception reports

OAuth failures that the package reports keep the exception class, origin
file and line, code and cause chain. Each exception in the chain changes in
place before it reaches the exception handler:

- The message becomes a stage summary, such as
  `MCP OAuth connected app revocation failed (RuntimeException).`, in place of
  the free-form message.
- Trace frames keep `file`, `line`, `function`, `class` and `type` and drop
  `args`.
- A `PDOException` loses its `errorInfo`. A `QueryException` reports its SQL
  as `[redacted]` with no bindings or connection details.

An exception with its own `context()` or `report()` method, or any
`JsonSerializable` exception in the chain, reaches the handler wrapped in an
internal report exception. The original exception is its previous cause, so
`reportable()` callbacks typed to the original class do not match. Inspect
`$e->getPrevious()` to reach it and treat its host-defined properties as
sensitive. The wrapper encodes to JSON as
`{"causes": [{"class", "message", "code", "file", "line", "trace"}, …]}` with
the redacted values above, and `serialize()` refuses it with a
`LogicException`.

### Audit `operation_id`

The `operation_id` of a claimed `oauth_grant_revoked` entry is now an opaque
UUID generated for the claim. It is no longer the
`oauth_pending_revocations` row id, which is the active lease credential.
Audit sinks and reports must not join `operation_id` to that table.

### Signing keys and internal data

Passport signing keys, the token encryption key, pending authorization
requests and pending revocation claims are held in `SensitiveParameterValue`
wrappers. Dumps and traces show them as opaque, and PHP `serialize()` of an
object that holds one throws an `Exception`. These are internal classes, so
only code that reached into them is affected.

### Testing fakes

`FakeApiKeyAuthenticator` keeps its valid and forbidden keys and the
`authenticatedBearers` history out of dumps and serialization, and
`FakeMcpCredentialBinder` does the same for `boundApiKeys`. Reading,
appending to, assigning and cloning these properties work as before.
`serialize()` of either fake now throws, `get_object_vars()`, array casts
and reflection no longer show the histories, and assigning a non-array or an
undeclared property throws a `TypeError`. `boundGrants` is unchanged.

## 1.0.0-rc.14

From `1.0.0-rc.13`, run:

```bash
composer require qiick/laravel-mcp-oauth:1.0.0-rc.14 --with-all-dependencies
php artisan mcp-oauth:check
```

Rebuild the config and route caches and restart long-lived workers after
deploying. No migrations or configuration changes are required.

### Attribute account security revocations

Pass the initiating user as the optional `actor:` argument to
`RevokeUserOAuthGrantsAction::execute()` or
`RevokeConnectedAppAction::revokeAfterAccountSecurityChange()`. For example,
after an administrator resets a password and revokes the subject's sessions,
call `execute($subject, RevocationReasonEnum::SessionsRevoked, actor: $administrator)`.
Resolve the actor through Passport's user provider. Omit `actor` or pass
`null` for unattended revocations. The existing grant store contract
receives the actor's auth identifier for the product's
`revoked_by` column. Products with that column can adopt this argument on
their existing schema.

## 1.0.0-rc.13

From `1.0.0-rc.12`, run:

```bash
composer require qiick/laravel-mcp-oauth:1.0.0-rc.13 --with-all-dependencies
php artisan mcp-oauth:check
```

Rebuild the config and route caches and restart long-lived workers after
deploying. No migrations or configuration changes are required.

### Refresh token rotation is always on

With the package wired, the token endpoint now always rotates refresh tokens,
also when the product sets `Passport::$revokeRefreshTokenAfterUse = false`.
Every MCP client is public, and reuse detection only works on a rotated
token. With the product MCP flag set, `mcp-oauth:check` now fails while that
setting is present: remove it.

### `mcp-oauth:check` checks the audience column

`mcp-oauth:check`, and the admin switch that relies on the same schema check,
now fail when `oauth_access_tokens.audience` is missing. Before, the check
passed and every code exchange answered 503. Add the column with the
host-owned binding stub (`vendor:publish --tag=mcp-oauth-binding-stub`).

## 1.0.0-rc.12

From `1.0.0-rc.11`, run:

```bash
composer require qiick/laravel-mcp-oauth:1.0.0-rc.12 --with-all-dependencies
php artisan mcp-oauth:check
```

Rebuild the config and route caches and restart long-lived workers after
deploying. No migrations or configuration changes are required.

### Redirect URI and client metadata parsing

Registration and CIMD now reject redirect URIs and client metadata URLs that
contain raw spaces, control characters, invisible formatting characters, ports
outside 1–65535, ports with leading zeroes, repeated trailing dots, or trailing
dots on loopback hosts (#230).

After upgrading, clients whose stored redirect URI fails the stricter parsing are
treated as blocked. Fix the redirect URI (for example replace
`http://localhost.:8080/` with `http://localhost:8080/`) and unblock the client
in administration, or register a new client.

`docs/public-api.md` now documents how MCP OAuth off matches fleet convention
F3 (administrator switch, 404 parity with unregistered routes, and 405 only when
OAuth is on). Repository governance files (`GOVERNANCE.md`, `CONTRIBUTING.md`,
`CODE_OF_CONDUCT.md`) were aligned with the fleet; they do not change runtime
behaviour.

## 1.0.0-rc.11

From `1.0.0-rc.10`, run:

```bash
composer require qiick/laravel-mcp-oauth:1.0.0-rc.11 --with-all-dependencies
php artisan mcp-oauth:check
```

Rebuild the config and route caches and restart long-lived workers after
deploying. No migrations or configuration changes are required.

Reapply existing MCP OAuth host blocks after upgrading so the current policy
applies to existing client registrations. Reapplying an active block preserves
its match mode and reason.

The README links to the [security policy](SECURITY.md). The changelog and this
guide now include the RC1 and RC2 release history (#233).

## 1.0.0-rc.10

From `1.0.0-rc.9`, run `composer require qiick/laravel-mcp-oauth:1.0.0-rc.10 --with-all-dependencies`,
then `php artisan mcp-oauth:check`. There is no migration. Restart long-lived
workers and rebuild the config and route caches after deploying the updated
code. One config default changes: `bind_consent_to_browser` is now `true`.

This release contains a security fix. Upgrade promptly.

### Redirect URI hosts

Clients with a bracketed redirect host that canonicalises to IPv4 must register
again with a supported redirect URI. For local callbacks, use the direct loopback
address `127.0.0.1` or `[::1]`.

### Outbound 1.0.0-rc.6 and Access 1.0.0-rc.9 or later

The package requires `qiick/laravel-outbound:^1.0.0-rc.6` and
`qiick/laravel-access:^1.0.0-rc.9`. Outbound releases up to rc.5 are affected by
[GHSA-47xv-f877-7fwf](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-47xv-f877-7fwf),
[GHSA-r3pv-xv7j-p946](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-r3pv-xv7j-p946)
or
[GHSA-rhg7-5ff2-679h](https://github.com/qiick-io/laravel-outbound/security/advisories/GHSA-rhg7-5ff2-679h).
Access releases up to rc.8 are affected by
[GHSA-8x9w-22g5-6xwx](https://github.com/qiick-io/laravel-access/security/advisories/GHSA-8x9w-22g5-6xwx)
or
[GHSA-cp83-pm58-gq9c](https://github.com/qiick-io/laravel-access/security/advisories/GHSA-cp83-pm58-gq9c).
Run `composer update qiick/laravel-mcp-oauth qiick/laravel-access qiick/laravel-outbound --with-all-dependencies`.

### Erasure runs a second pass after the commit

`McpOAuthEraser::erase()` repeats its pass once after the commit, in its own
transaction, to erase a token issued while it was starting. If you call it
inside a transaction of your own:

- The second pass runs after your commit, not inside `erase()`.
- If it fails, a `RuntimeException` leaves your `DB::transaction()` call although
  everything in that transaction is already committed. Do not treat it as a
  rollback. Call `erase()` again with the same arguments.
- The failure also stops the other after-commit callbacks still waiting on the
  shared transaction: for example queued jobs, and the events of erasers called
  after this one. `SubjectErasedEvent` is not dispatched either. Run them again yourself,
  or call the eraser in a transaction of its own.

The report no longer has a `detached:oauth_refresh_tokens` store. Keep
`mcp-oauth:prune-unused-clients` scheduled: it is the only job that deletes
refresh tokens without an access token.

### Consent is bound to the browser by default

`mcp-oauth.bind_consent_to_browser` now defaults to `true`. A product that
never set the key, or whose published `config/mcp-oauth.php` has no such key,
gets the binding with this release:

- The first `GET /oauth/authorize` answers a redirect to a continuation on the
  same route and sets the `__Host-mcp-oauth-consent` cookie. A signed-in user
  makes two authorize GETs, a guest commonly three, and each counts toward the
  authorize limits. Tests that expect the consent page on the first GET must
  follow the redirect with the cookie.
- Rendering the page, previewing access, approving and denying need the
  matching cookie. An authorization that is open during the deploy answers 403:
  the user starts it again.
- The cookie is `Secure`. On a plain-HTTP localhost issuer a browser that drops
  `Secure` cookies there (Safari) gets a 403 on consent.
- Adopt the consent page contract first if you have not:
  [Browser and confirmation protections](docs/consent-page.md#browser-and-confirmation-protections).

To keep the old behaviour, set the key in the product's `config/mcp-oauth.php`.
Do this only for local plain-HTTP development, for example:

```php
'bind_consent_to_browser' => str_starts_with((string) config('app.url'), 'https://'),
```

A product that already sets the key changes nothing.

### Changed responses

- **Client registration:** `contacts`, `software_id` and `software_version` with
  control or invisible formatting characters are refused with
  `invalid_client_metadata`, like the client name.
- **`POST /oauth/token`** answers 503 `temporarily_unavailable` instead of 500
  when the database fails while it issues tokens. Update monitoring that
  expects the 500.
- **Discovery documents** answer 404 to every method while OAuth is off. With
  OAuth on, a plain `OPTIONS` answers 405. CORS preflights do not change.
- **`mcp-oauth:check`** also warns about a default port in `APP_URL`, such as
  `https://host:443`. The warning does not change its exit code.

### Changes for product code

- **Token events:** listeners of Passport's `AccessTokenCreated`,
  `AccessTokenRevoked` and `RefreshTokenCreated` now run inside the refresh
  transaction. Dispatch queued jobs from them with `afterCommit()`.
- **`RevokeConnectedAppAction::execute()`** throws `AuthorizationException` for
  a grant that is not the given user's own. Find the grant with
  `ConnectedAppsService::activeGrantOf()`.
- **Client administration routes:** the permission middleware you name for
  `McpOAuthAdminRoutes::register()` must be an instance-level one, because these
  routes act on the whole instance.
- **No longer public API:** `Bridge\FamilyRevokingRefreshTokenRepository`,
  `McpOAuthRoutes::servingProblems()`, `laravelMcpOAuthRouteNames()` and
  `foreignPassportRouteNames()`, and `RetiredEnvironmentGuard::retiredSwitches()`
  and `presentVariables()`. Use `mcp-oauth:check` for what the five methods report.

## 1.0.0-rc.9

From `1.0.0-rc.8`, run `composer require qiick/laravel-mcp-oauth:1.0.0-rc.9`,
then `php artisan migrate` and `php artisan mcp-oauth:check`. Restart
long-lived workers and rebuild the route cache after deploying the updated
code. No config key changes.

### Indexes on Passport's tables

One new migration indexes `client_id` on Passport's `oauth_access_tokens` and
`oauth_auth_codes`. It changes no column or row and skips a table that already
has an index starting with `client_id`. PostgreSQL blocks writes to a table
while it builds the index, so run it in a quiet period when the table holds
millions of tokens, or create the index `CONCURRENTLY` first.

With `mcp-oauth.migrations.load` set to `false`, publish the new migration or
add the two indexes yourself. `mcp-oauth:check` exits 1 while either is missing.

### Before you deploy

- **`mcp_path`:** a value with a dot segment, such as `../admin` or an encoded
  `%2e%2e`, now stops the application at boot. Write the resolved path.
- **`passport.guard`:** `mcp-oauth:check` exits 1 while OAuth is on and this is
  not a session guard. Consent already answered 500 in that state.
- **New warnings:** `mcp-oauth:check` also warns about the `array` cache store
  and an upper-case scheme or host in `APP_URL`. These do not change its exit code.

### Changed responses

- **Blocking a broad redirect host:** `POST mcp-oauth-clients/blocked-hosts`
  answers 422 on `is_confirmed` for loopback, a bare top-level domain with its
  subdomains, and the server's own host or, with subdomains, a parent domain of
  it. An admin page of your own must show that message and repeat the request
  with `is_confirmed` set to true. Other hosts need no confirmation.
- **Cache outage:** register, authorize, token, revoke and `/mcp` answer 503
  `temporarily_unavailable` instead of 500 while the cache store is
  unreachable. Update monitoring that expects the 500.
- **Erasure and export:** an empty user key, or one with surrounding
  whitespace, throws `InvalidArgumentException` instead of returning a report
  with no rows.

### Connected apps pages

`ConnectedAppsService` and `RevokeConnectedAppAction` are now public API. If
your product reached its own grants through internal classes, switch to these.
See [Connected apps pages of your own](docs/public-api.md#connected-apps-pages-of-your-own).

## 1.0.0-rc.8

From `1.0.0-rc.7`, run `composer require qiick/laravel-mcp-oauth:1.0.0-rc.8`.
Restart long-lived workers after deploying the updated code. There are no
config or database changes.

An authorization request with `prompt=none` now redirects back to the client
only when the signed-in user has an active grant for it. Any other request
gets a 400 `interaction_required` on the server. A client that uses
`prompt=none` to detect a missing sign-in or consent must start a normal
authorization request instead. Other requests are unaffected.

## 1.0.0-rc.7

From `1.0.0-rc.6`, run `composer require qiick/laravel-mcp-oauth:1.0.0-rc.7`.
Restart long-lived workers after deploying the updated code. No database
migration is required. New callback registrations reject percent-encoded dot
segments, including those exposed when a server decodes a path separator.

### Scheduled Passport purges

Update existing Passport retention jobs to `passport:purge --expired --hours=720`
for the default 30-day refresh token lifetime. Use at least 24 hours per day
of the longest refresh token lifetime still in use. Run `php artisan mcp-oauth:check`
to check Laravel's scheduled commands. Update any external cron entries that
run the purge as well.

## 1.0.0-rc.6

From `1.0.0-rc.5`, run `composer require qiick/laravel-mcp-oauth:1.0.0-rc.6`.
No database migration is required.

OAuth now requires a bound `AdminSwitchContract`. Wired products that already
return `true` when the setting is unset keep OAuth enabled by default. An
installation that relied on the unbound fallback must bind its product setting
before upgrading. While either retired published switch is present, application
and maintenance boots succeed with OAuth off. See [the admin setting](#oauth-onoff-the-admin-setting-only).

If you override `MCP_OAUTH_SPEC_REVISION` or the published
`mcp-oauth.spec_revision` value, use a valid calendar date in `YYYY-MM-DD`
format. Impossible dates now stop the application at boot. Correct the
configured value before upgrading and rebuild the config cache.

After removing retired published keys, clear and rebuild the Laravel config
cache, run `php artisan mcp-oauth:check` and rebuild the route cache before
serving traffic. The check names any retired keys still present.

`mcp-oauth:prune-revoked --dry-run` now includes consents that would expire
during reconciliation and excludes rows already counted by the client purge.
The product's grant store purges its own grants only during a live run.

## 1.0.0-rc.5

Update from `1.0.0-rc.4` with:

```bash
composer require qiick/laravel-mcp-oauth:1.0.0-rc.5
```

This release requires no schema migration.

### Passport token encryption

This is a breaking credential-format change in the RC line for products using
the default encryption key. The server now uses a Defuse key derived from the
current `APP_KEY` by [domain-separated HKDF](README.md#keys-digests-and-rotation).
Outstanding authorization codes and refresh tokens issued with the previous
default are invalid after the deploy. The token endpoint returns HTTP 400
`invalid_grant`. Clients must start authorization again once. Existing signed
access tokens remain valid until their normal expiry or revocation. Use
Connected apps to revoke a grant when its client only has an old refresh token.

Deploy the same package version and current app key across every issuer
replica at cutover and restart long-lived workers. Mixed versions cannot
exchange each other's codes or refresh tokens. Products using the default
key get the faster path by upgrading the package. Products that explicitly
return a string from `Passport::encryptTokensUsing()` keep their existing
encryption and credentials if the string stays the same, including across
`APP_KEY` rotation. The password-based path still has the same cost. To opt
in to the faster default, remove the override and plan the same one-time
re-authorization.

Host code that decrypts League authorization codes or refresh tokens itself
must use the same derived `Defuse\Crypto\Key` on the default path. Pass it to
`CryptTrait::setEncryptionKey()` or `Crypto::decrypt()`. To keep an existing
password-based reader, configure an explicit string using
`Passport::encryptTokensUsing()` and use that same string in the reader.

Rotating `APP_KEY` also invalidates outstanding codes and refresh tokens on the
default path. League uses the derived key for the current app key only.
`APP_PREVIOUS_KEYS` remains available to Laravel's own encrypter for its data.

#### Standalone Passport issuers

For an issuer that runs Passport directly, such as Externa, adapt Passport's
authorization server factory. Use the same key resolver in the factory and
in any product code that decrypts a code or refresh token for revocation.
This resolver preserves an explicit Passport string override and matches the
package's default derivation for issuers that later adopt the package.

```php
use Defuse\Crypto\Encoding;
use Defuse\Crypto\Key;
use Illuminate\Contracts\Encryption\Encrypter;
use Laravel\Passport\Passport;

function leagueTokenEncryptionKey(Encrypter $encrypter): Key|string
{
    $keyMaterial = Passport::tokenEncryptionKey($encrypter);

    if (Passport::$tokenEncryptionKeyCallback !== null) {
        return $keyMaterial;
    }

    $keyBytes = hash_hkdf(
        'sha256',
        $keyMaterial,
        Key::KEY_BYTE_SIZE,
        'qiick/laravel-mcp-oauth:token-encryption:v1',
    );

    return Key::loadFromAsciiSafeString(
        Encoding::saveBytesToChecksummedAsciiSafeString(Key::KEY_CURRENT_VERSION, $keyBytes),
    );
}
```

In the factory, pass `leagueTokenEncryptionKey($encrypter)` as the fifth
argument to League's `AuthorizationServer` constructor, in place of
`Passport::tokenEncryptionKey($encrypter)`. Keep Passport's existing signing
key, repositories, response type, grant configuration, and token settings.
League supplies the encryption key to the authorization-code and refresh
grants for issuance and exchange and to the response that encrypts refresh
tokens. Pass the same resolver's result to any custom revocation action that
decrypts those payloads. Deploy the factory and revocation changes together.
[Passport factory](https://github.com/laravel/passport/blob/v13.12.0/src/PassportServiceProvider.php) ·
[League authorization server](https://github.com/thephpleague/oauth2-server/blob/9.3.0/src/AuthorizationServer.php)

## 1.0.0-rc.4

Update from `1.0.0-rc.3` with:

```bash
composer require qiick/laravel-mcp-oauth:1.0.0-rc.4
```

There is no schema migration and no config, export or contract change. The
release records the fleet standards work (security policy, release provenance,
naming exceptions, Boost guidance and CI), so nothing in a product needs to
change.

## 1.0.0-rc.3

Update from `1.0.0-rc.2` with:

```bash
composer require qiick/laravel-mcp-oauth:1.0.0-rc.3
```

There is no schema migration for this release. The consent and grant
protections use the existing OAuth tables and revocation fields.

### Connected apps can report pending revocation

Every product using the package's Connected apps revoke route can receive
HTTP 409 when an existing revocation is still finishing. Show the user that
the app's credentials are disabled and its revocation is still pending.
Keep the grant visible with a pending status, and let the user refresh the
list to check for completion. Show the completed state once the grant is revoked.

### Adopt the consent and grant protections

Run the normal package upgrade. There is no data migration for these features.

- Adopt the consent page changes and enable `bind_consent_to_browser` on the
  HTTPS issuer. Restart any already open authorization when turning it on.
- Bind the product's F-step-up verifier and frame guard. Update the consent
  component before marking scopes sensitive. Copy the approved sensitive subset
  through the product grant store, including on reads of revoked grants.
  [Consent page contract](docs/consent-page.md#browser-and-confirmation-protections)
- Implement `AccountGrantStoreContract` and wire the account revocation action
  and existing-event audit listener in the product. Handle incomplete account
  revocation. Map the new audit reasons.
  [Account cleanup and auditing](docs/audit.md#account-and-administrator-revocation)
- Implement the optional history and admin adapters before enabling those
  views. [Grant administration](docs/public-api.md#grant-administration)

Products still on a beta or an earlier release candidate should apply the
sections below as well.

## 1.0.0-rc.2

Update from `1.0.0-rc.1` with:

```bash
composer require qiick/laravel-mcp-oauth:1.0.0-rc.2
```

There is no schema migration for this release.

- Build and maintenance Artisan commands (`package:discover`, config, optimize,
  view, route and event cache commands, `migrate:status` and any `*:upgrade`
  command) now continue with a warning while a retired `MCP_OAUTH_*` switch is
  still set, so Composer `post-autoload-dump` and the product upgrade can run.
  Ordinary boots still refuse it and OAuth stays off. If you published
  `config/mcp-oauth.php` with the older hard throw, replace that block with
  `RetiredEnvironmentGuard::assertMayLoadConfiguration()` or delete the
  published file. See [OAuth on/off](#oauth-onoff-the-admin-setting-only).
- Optionally implement `BatchGrantLookupContract` on the product's
  `GrantStoreContract` binding to read grants in bulk during consent retention.
  See the [public API](docs/public-api.md).

## 1.0.0-rc.1

From a beta, apply every section below.

The release candidate requires both `qiick/laravel-outbound:^1.0` and
`qiick/laravel-access:^1.0`. Update any explicit 0.x pins in the product.
While a dependency is available only as a release candidate, opt into that
dependency's RC in the product's root Composer requirements with `^1.0@RC`.
Use stable 1.x dependencies for a stable release.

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

`MCP_OAUTH_ENABLED` and the `enabled` config key are retired. A bare host stays
off. A wired product can enable OAuth by default and let an administrator turn
it off through the product UI.

- Bind `AdminSwitchContract` in a service provider's `register()` to the
  instance setting. `isEnabled()` returns the stored administrator choice or
  the product default when unset. Return `true` for that default in a product
  that ships with OAuth enabled, and return `false` when the store is unreadable.
  Write the setting only through `SwitchMcpOAuthAction`. The package resolves
  the binding on every read so a scoped or per-request binding works. A factory
  that throws counts as off.
- An unbound switch keeps OAuth off. `mcp-oauth:check` reports
  `Admin setting: unbound (off)` and asks for the binding.
- `mcp_enabled` (the product MCP flag) now also marks the package as wired.
  While it is null, OAuth stays off, boot does not check the adapters, and the
  package leaves Passport's grants and keys alone and schedules no retention
  jobs.
- Carry an existing administrator choice into the product setting before deploying.
  Remove `MCP_OAUTH_ENABLED` from the environment and `enabled` from the
  published config. With a retired published key present, the application and
  maintenance commands boot and OAuth stays off. `mcp-oauth:check` names each
  key that needs removal. A retired environment variable still blocks HTTP,
  queue workers, the scheduler and commands that issue or validate tokens.
  On the PHP CLI and PHP debugger, build and maintenance
  Artisan commands
  (`package:discover`, `config:clear` / `config:cache`, `optimize` / `optimize:clear`,
  view / route / event cache, `migrate:status`, and any `*:upgrade` command)
  continue with a warning so Composer `post-autoload-dump` and the product
  upgrade can run. OAuth stays off even if a product provider binds its MCP
  flag later in the boot.
  Register any other carry-over command with
  `Qiick\McpOAuth\RetiredEnvironmentGuard::allowCommands(...)` from
  `beforeBootstrapping(RegisterProviders::class)` before providers load.
  If you published `config/mcp-oauth.php` with the older hard throw, replace
  that block with `RetiredEnvironmentGuard::assertMayLoadConfiguration()` or
  delete the published file. A config cache built with a retired switch
  records its name and still blocks serving after the variable is removed.
  Remove the keys, clear the Laravel config cache, then rebuild it.
- `mcp_enabled` is parsed, not cast: a config key or closure that yields
  `off`, `no`, `false` or any value that is not a recognised true
  (`true`, `1`, `on`, `yes`) keeps OAuth off.
- Tests that set `mcp-oauth.enabled` bind `Qiick\McpOAuth\Testing\FakeAdminSwitch`
  instead (no server reset needed), or set `mcp_enabled` to null for a
  product that has not wired the package.

### Client ID Metadata Documents

Remove `MCP_OAUTH_CIMD_ENABLED` from the environment and delete the legacy
`cimd.enabled` entry in any published `config/mcp-oauth.php`. If an
administrator previously opted out through either switch, carry that
choice into the product's instance setting before deployment (the product
upgrade may do this while the variable is still set; see the OAuth on/off
section and `RetiredEnvironmentGuard`).
Ordinary boots refuse the retired environment variable, and allow-listed
maintenance commands warn and keep OAuth off. The retired published key allows
boot with OAuth off. Clear and rebuild the config cache after removing both.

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

### Signing key storage

Apply the additive `create_oauth_signing_keys_table` migration on the Passport
connection and run `php artisan mcp-oauth:check` before serving traffic. Products
that publish their migrations must publish this file too. Existing Passport
environment and file keys keep signing as before. On deployments with no
external keys, the check provisions an encrypted key on the shared database.
Keep the same app keys on every replica. Roll back application code without
rolling back the signing table if you intend to return to managed keys.

### Apply the new bookkeeping migrations in place

Existing deployments with the package tables installed can keep their data.
Apply the new `add_bookkeeping_to_oauth_signing_keys_table` and
`add_schema_version_to_oauth_pending_revocations_table` migrations with
`php artisan migrate` on the Passport connection, then run
`php artisan mcp-oauth:check`. If the product owns copies of the package
migrations, copy just these two new files, preserving their filenames. Keep
the already-run create migrations and their migration history intact.
The new fields preserve encrypted keys and pending requests. Legacy key rings
start with unknown timestamps. Rotation records the next update in UTC.

Deployments on an older disposable beta schema can rebuild their disposable
test database. For populated installations, use `mcp-oauth:check` to identify
older schema differences and apply the corresponding additive product
migrations before switching traffic. Apply Laravel Access's migrations before
the OAuth grant binding migration on the shared database.

### Removed public APIs and user identifiers in events

Remove implementations of the unused `OAuthUserResolverContract`.
Use `RedirectUriGuard::isAcceptableForRegistration()` for redirect registration
checks in place of `isAllowedScheme()`. The deprecated
`areExactlyEqual()` and `clientHasExactRedirectUri()` are gone. Use the
OAuth authorize flow to check a registered redirect, including the loopback
port rule.

Update OAuth event listeners that treated `userIdentifier` or
`actorIdentifier` as a Passport user key. Both fields now carry the same
application-key HMAC pseudonym as the access token's JWT `sub`. Changing
`APP_KEY` changes future pseudonyms. The product audit adapter still receives
the user model when the package has one.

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
`McpClientOrganisationReassignedEvent` after commit. Apply any schema updates reported by `mcp-oauth:check` before issuing new credentials.

The ownership trigger is an additional database-level defence and is enabled
by default. MySQL with binary logging can require privileges that a managed
database withholds. On a recognised privilege denial, the migration logs a
warning and continues with the application guard. To skip the attempt, set `mcp-oauth.migrations.client_organisation_trigger`
to `false` in the product's config before migrating. Remove the retired
`MCP_OAUTH_MIGRATIONS_CLIENT_ORGANISATION_TRIGGER` variable at any value,
and replace its `env()` call with the product's configured boolean.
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
