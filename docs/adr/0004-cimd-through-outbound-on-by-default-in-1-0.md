# 0004 CIMD through outbound; on by default in 1.0

## Status

Accepted

## Date

2026-12-10

## Context

Client ID Metadata Documents need an HTTP fetch of operator-supplied URLs. Duplicating SSRF rules inside this package would fork the outbound guard. Shipping 1.0 without CIMD would freeze a registration story clients already expect.

## Decision

1.0 includes Client ID Metadata Documents and turns them on by default. Fetches go through `qiick/laravel-outbound` so SSRF pinning stays in one place. The fetcher contract is package-owned; its default binding uses an isolated outbound stack. Document URLs resolve to Passport client ids, and revalidation never accepts a stale callback or follows a redirect. Because outbound is a hard dependency, outbound reaches 1.0 before this package does.

## Alternatives considered

- Keep CIMD off forever: rejected for 1.0; dynamic clients expect metadata documents.
- Fetch with a local HTTP client: rejected; SSRF policy must not fork.
- Freeze a public fetcher before the runtime existed: rejected earlier; the typed transport result waited until outbound wiring landed.

## Consequences

Products adopt outbound before enabling MCP OAuth 1.0. CIMD failures are explicit (invalid document versus transient fetch) and do not fall back to stale callbacks.

## Links

- Fleet: [Security and release defaults](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0010-security-and-release-defaults.md)
- Dependency: [qiick-io/laravel-outbound](https://github.com/qiick-io/laravel-outbound)
