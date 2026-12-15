# 0001 Laravel-native MCP authorization server package

## Status

Accepted

## Date

2026-11-20

## Context

Remote MCP clients expect OAuth 2.1 with PKCE and usually dynamic client registration. Products already authorize machine access with API keys. A central token service would force every single-product install to run a second identity stack.

## Decision

Each product is the OAuth authorization server for its own `/mcp`, built on Laravel Passport and `laravel/mcp` as shipped. This package wraps consent, governed dynamic client registration, redirect URI rules, host blocking, refresh-token family revocation, RFC 6750 errors and fail-closed signing-key checks. Passport's own routes are never registered; Passport tables stay as upstream publishes them.

## Alternatives considered

- Central MCP authorization server for every product: rejected; self-hosted single-product installs must not depend on a second service.
- Close dynamic client registration: rejected; major connectors need it, so governance replaces a hard close.

## Consequences

API keys and OAuth grants share one product authorizer through contracts. Identical security code is not copied between products.

## Links

- Fleet: [Shared packages](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0007-shared-packages-cross-cutting.md)
- Related product note: [externa-core ADR 0001](https://github.com/qiick-io/externa-core/blob/develop/docs/adr/0001-mcp-oauth-laravel-native.md)
