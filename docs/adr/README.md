# Architecture Decision Records

Package-specific architecture decisions for `qiick/laravel-mcp-oauth`. Fleet-wide decisions (shared packages, migrations freeze, conventions, security defaults) live once in [`qiick-io/app-ui` `docs/adr/`](https://github.com/qiick-io/app-ui/tree/develop/docs/adr) and are linked from here when useful, not copied.

Format: [MADR-light](https://github.com/adr/madr/blob/main/docs/madr-light/template.md).

## Index

| # | Title | Date | Status |
|---|-------|------|--------|
| 0001 | Laravel-native MCP authorization server package | 2026-11-20 | Accepted |
| 0002 | Shared package with product-owned enablement | 2026-11-22 | Accepted |
| 0003 | Standard oauth table names | 2026-11-22 | Accepted |
| 0004 | CIMD through outbound; on by default in 1.0 | 2026-12-10 | Accepted |
| 0005 | RFC 9068 JWT access tokens | 2026-12-10 | Accepted |
| 0006 | RFC 7009 revocation semantics | 2026-11-23 | Accepted |
| 0007 | Revoked credential retention window | 2026-11-22 | Accepted |
| 0008 | Standard personal-data eraser shape | 2026-11-24 | Accepted |
| 0009 | Consent and grant lifecycle protections | 2026-12-15 | Accepted |
| 0010 | Ship Laravel Boost guidance in the package | 2026-12-16 | Accepted |
| 0011 | Keep the public design names at 1.0 | 2026-12-17 | Accepted |
| 0012 | Keep the public names in the domain namespaces at 1.0 | 2026-12-25 | Accepted |

## Fleet decisions this package implements

- [Shared packages for cross-cutting concerns](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0007-shared-packages-cross-cutting.md)
- [Security and release defaults](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0010-security-and-release-defaults.md)
- [Core hardening and migrations freeze](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0006-core-hardening-and-migrations-freeze.md)

## How to add a new ADR

1. Add `NNNN-kebab-title.md` with the next number.
2. Use Status, Date, Context, Decision, Alternatives considered, Consequences, Links.
3. Keep the record to one screen; link fleet ADRs in app-ui instead of restating them.
4. Update this index.
