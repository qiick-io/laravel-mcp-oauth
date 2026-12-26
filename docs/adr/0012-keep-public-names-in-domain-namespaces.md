# 0012 Keep the public names in the domain namespaces at 1.0

## Status

Accepted

## Date

2026-12-25

## Context

[ADR 0011](0011-keep-public-design-names-at-1-0.md) records the public names in the root namespace that do not end with a fleet role suffix, and closes that list: a new exception needs a new record. Four `@api` classes in sub-namespaces that are not fleet roles were not on it, and no test looked at them, because the shared naming test covers only the role sub-namespaces:

- `Erasure\McpOAuthEraser` and `Erasure\ErasureReport`
- `Export\McpOAuthExporter`
- `Bridge\FamilyRevokingRefreshTokenRepository`

## Decision

Keep the four names. Nothing is renamed for `1.0.0`.

- The eraser, its report and the exporter have the names the fleet erasure and export standards prescribe for every package ([erasure](../agents/erasure.md), [operations](../agents/operations.md)).
- `FamilyRevokingRefreshTokenRepository` extends Passport's `RefreshTokenRepository` and replaces it in the container while OAuth is on, so it keeps that name.
- The classes are listed in `tests/Arch/naming-architecture.php` (`publicDesignNames`). `tests/Arch/RootNamespaceNamingTest.php` fails for any other public class outside the root without a role suffix, and for a stale entry. Test doubles keep the `Fake` prefix.

## Alternatives considered

- Rename them to `*Service`. The first three would then differ from the other packages and from the fleet standard, and the last would hide which Passport class it replaces.
- Mark `FamilyRevokingRefreshTokenRepository` as `@internal`. It has been listed as public API since the release candidates, so removing it is a separate decision.

## Consequences

The list is closed, as in ADR 0011: adding to it needs a new record. A rename is a breaking change for `2.0.0`.

## Amendment (2026-12-26)

`FamilyRevokingRefreshTokenRepository` became `@internal` before `1.0.0` after a
fleet usage check found no direct consumers. It keeps its name and Passport
container binding. The public naming exception now covers only the eraser,
its report and the exporter.

## Links

- [Public API and deprecation policy](../public-api.md)
- [Adoption issue](https://github.com/qiick-io/laravel-mcp-oauth/issues/98)
