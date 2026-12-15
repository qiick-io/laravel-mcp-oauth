# 0007 Revoked credential retention window

## Status

Accepted

## Date

2026-11-22

## Context

Immediate hard-deletes remove evidence of abuse and make support investigations harder. Infinite retention of revoked OAuth rows creates needless personal data.

## Decision

Revoked clients and grants are kept for 90 days for audit, then deleted by prune/purge commands (`revoked_retention_days`). A denial writes one `denied` consent record, also kept 90 days, without changing grants or credentials. When a user belongs to several organisations, consent asks which organisation the grant belongs to.

## Alternatives considered

- Delete revoked rows immediately: rejected; short retention is needed for audit and abuse review.
- Keep revoked rows forever: rejected; retention must be bounded.

## Consequences

Exporters and erasers treat consent evidence under the documented retention rules. Products must not invent a second retention clock for the same rows.

## Links

- Related: [0008 Standard personal-data eraser shape](0008-standard-personal-data-eraser-shape.md)
