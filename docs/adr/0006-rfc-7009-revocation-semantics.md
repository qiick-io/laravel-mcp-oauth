# 0006 RFC 7009 revocation semantics

## Status

Accepted

## Date

2026-11-23

## Context

Clients need a predictable revocation endpoint that is not a token oracle and that matches grant lifecycle expectations.

## Decision

Revoking a refresh token invalidates every access and refresh token of its family and the product grant (`Client` reason). Revoking an access token invalidates that token and the refresh tokens issued with it; the grant stays. Tokens invalidated this way are deleted so a later presentation is unknown and never counts as reuse. Authenticated well-formed requests always return empty 200, including unknown tokens; malformed requests stay 400 and failed client authentication stays 401.

## Alternatives considered

- Treat client revocation as reuse/theft: rejected; a client's own revoke must not raise a theft signal.
- Always destroy the grant on access-token revoke: rejected; other token pairs on the grant may remain valid.

## Consequences

Disconnect flows revoke the refresh token. Partial access-token revoke leaves sibling families intact.

## Links

- Related: [0007 Revoked credential retention window](0007-revoked-credential-retention-window.md)
