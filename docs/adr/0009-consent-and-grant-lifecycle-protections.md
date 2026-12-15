# 0009 Consent and grant lifecycle protections

## Status

Accepted

## Date

2026-12-15

## Context

Passport and this package issue OAuth credentials. Products own browser authentication, the consent component, role and organisation policy, and grant storage. The package schema is frozen at the release candidate. Eight protections were assessed against those boundaries.

## Decision

| Protection | Fit and decision |
| --- | --- |
| Approval step-up | Approving creates usable credentials. Use the existing fleet browser verifier through an optional product adapter, with the five-minute window, strong methods and impersonation refusal. Deny needs no access elevation. |
| Browser binding | The single issuer gives the continuation one cookie origin. Bind the continuation and its first decision to a short-lived host-only cookie and the existing atomic cache claim. The original authorize URL can start a new flow in any browser. The redirect is opt-in and its GETs count toward the authorize rate limits. |
| Frame check | The product owns the component and the package already sends both anti-framing headers. Ship a top-level render guard as an extra browser-side layer. |
| Account changes | Global session and factor invalidation should retire independent OAuth credentials. Products call a reasoned action that uses the existing recoverable revocation path. |
| Refresh reuse audit | The existing post-commit event has the public grant and client IDs and affected row count. Expose a listener for the existing activity sink. |
| Revoked history | The store already supplies revocation time and reason. Opt into a 30-day user view of those rows and keep the existing audit retention policy. |
| Organisation oversight | The product knows current membership and protected roles. Add a first-party API around its tenant-scoped adapter, gate the mutation with step-up and refuse super-administrator targets. |
| Sensitive scopes | The product owns scope semantics. Mark its sensitive choices, require explicit opt-in and retain the selected subset in the product grant and existing consent evidence metadata. |

## Alternatives considered

- Package-owned factors, issuer-specific federation flows and inferred super-administrator roles would duplicate product policy. Use the fleet adapter and the product's tenant and role queries.
- Automatically coupling all Laravel logout events to OAuth revocation would terminate independent client access when one browser signs out. Hook account-wide and security lifecycle actions explicitly.
- A separate consent or history table would duplicate available metadata and timestamps. The existing cache claim and grant fields cover these needs without a migration.
- A shared authentication timestamp, automatic selection of requested sensitive scopes and JavaScript-only anti-framing would lose assurance, consent intent or enforcement respectively.

## Consequences

Each product adopts its optional adapters and component changes together, including the user-specific and organisation-specific read and permission tests. Established route names, grant store methods, event payloads and schema remain compatible. The 30-day view and storage retention have different purposes and use the same revocation timestamp.

## Links

- [Fleet step-up standard](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0009-step-up-confirmation-standard.md)
- [RFC 9700 §4.14.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2) and [§4.16](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.16)
- [Revoked credential retention](0007-revoked-credential-retention-window.md)
- [Implementation pull request #165](https://github.com/qiick-io/laravel-mcp-oauth/pull/165)
