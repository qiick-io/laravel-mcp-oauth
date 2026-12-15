# 0005 RFC 9068 JWT access tokens

## Status

Accepted

## Date

2026-12-10

## Context

Opaque access tokens make resource servers re-query the authorization server for every request. MCP resource servers need a standard JWT profile they can validate locally.

## Decision

Access tokens adopt [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068): header `typ` is `at+jwt`, with claims `iss`, `aud` (the resource), a public `sub`, `client_id` and `scope`. Resource servers validate `typ`, `iss` and `aud` before honouring a token. The change lands before the package release candidate.

## Alternatives considered

- Keep opaque tokens only: rejected; MCP resource servers need offline audience checks.
- Custom JWT claim set: rejected; RFC 9068 already defines the profile.

## Consequences

Token issuance, introspection docs and conformance checks follow the JWT profile. Older opaque-only assumptions are removed before RC.

## Links

- Fleet: [Security and release defaults](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0010-security-and-release-defaults.md)
