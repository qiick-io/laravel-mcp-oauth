# 0011 Keep the public design names at 1.0

## Status

Accepted

## Date

2026-12-17

## Context

The fleet naming rules ask every class to end with its role suffix and every boolean-returning method to start with `is`, `has`, `can` or `should`. The public API freezes at `1.0.0`, so a name is either changed now or kept for the whole `1.x` line. Three release candidates are out and products already call these names.

The review before `1.0.0` found these public names outside the rules:

- Root `@api` classes named for what they are in OAuth, not for a fleet role: `McpOAuthServer`, `AccessTokenAuthenticator`, `RedirectUriGuard`, `RetiredEnvironmentGuard`, `ClientThrottleKey`, `McpOAuthReadiness`, `McpOAuthRoutes`, `McpOAuthAdminRoutes` and `McpOAuthSettingsRoutes`. The internal root class `ClientMetadataUriGuard` is not frozen and may be renamed in any release.
- Predicates on those classes: `McpOAuthServer::acceptsResource()`, `McpOAuthServer::supportsClientIdMetadataDocuments()` and `RedirectUriGuard::clientHasBlockedRedirectHost()`.
- Boolean config keys without a prefix: `mcp_enabled`, `companion.enabled`, `revocation_enabled`, `bind_consent_to_browser`, `cimd.consent_displays_metadata_document_host`, `retention.schedule`, `migrations.load` and `migrations.client_organisation_trigger`.

## Decision

Keep every name above as a documented exception. Nothing is renamed for `1.0.0`.

- The root classes are listed in `tests/Arch/naming-architecture.php` (`rootDesignNames.frozen`). The shared naming test covers only the role sub-namespaces, so `tests/Arch/RootNamespaceNamingTest.php` guards the root: a root class without a fleet role suffix fails unless it is on that list, or is `@internal` and listed as such.
- `GrantStoreContract::revoke()` and the actions' `execute()` return a boolean outcome of a command, not a predicate, so the prefix rule does not apply to them.
- The boolean rule covers variables, columns, props and methods, not config keys, and the fleet's switch convention is `<feature>.enabled`. The config keys are listed here only so the freeze is deliberate.
- New public classes and methods follow the naming rules. A class that fits a fleet role goes in its role namespace with its suffix, as `Services\*Service` and `Actions\*Action` already do.

## Alternatives considered

- Rename before `1.0.0` (for example `McpOAuthServerService`, `McpOAuthRoutes` to a `*Service`, `isAcceptedResource()`). Every product would have to change its route registration, container bindings and published config in the same release, for no change in behaviour. The suffixed names also read worse: `Guard`, `Authenticator` and `Routes` already say what the class does.
- Rename and keep deprecated aliases through `1.x`. That doubles the frozen public surface the deprecation policy has to carry.

## Consequences

The exception list is closed: adding to it needs a new record. A rename of any of these names is a breaking change for `2.0.0` under the deprecation policy.

## Links

- [Public API and deprecation policy](../public-api.md)
- [Naming rules](../agents/code.md#role-suffixes)
- [Adoption issue](https://github.com/qiick-io/laravel-mcp-oauth/issues/98)
