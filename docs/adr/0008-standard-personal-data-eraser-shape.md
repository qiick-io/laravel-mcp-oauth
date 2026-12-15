# 0008 Standard personal-data eraser shape

## Status

Accepted

## Date

2026-11-24

## Context

OAuth grants, Passport tokens and consent records identify people. Erasure must revoke credentials without destroying consent evidence required for abuse review.

## Decision

`McpOAuthEraser` follows the fleet eraser shape. It revokes and scrubs grants through additive grant-store erase methods, deletes Passport tokens/codes/exchanges for those grants, and anonymises consent records while keeping them until `retention_until`. Organisation-scoped runs use principal-scoped grant erase and leave organisation-less Passport/consent rows out of scope by design.

## Alternatives considered

- Cascade-delete consent with the user: rejected; denied and granted consent can be evidence.
- Call api-keys APIs from this eraser: rejected; product orchestrators order mcp-oauth then api-keys explicitly.

## Consequences

Grant stores expose erase helpers before 1.0. Reports list every store touched, with counts only.

## Links

- Fleet: [Shared packages](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0007-shared-packages-cross-cutting.md)
