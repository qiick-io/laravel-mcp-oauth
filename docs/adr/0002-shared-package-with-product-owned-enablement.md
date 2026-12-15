# 0002 Shared package with product-owned enablement

## Status

Accepted

## Date

2026-11-22

## Context

Copying MCP OAuth code between products recreated the same host-block, refresh-reuse and re-consent bugs. Operators also need a clear switch that does not require a redeploy of Composer packages.

## Decision

Every product ships this shared core. Enablement lives in the product's own settings store through `AdminSwitchContract`. API keys stay available independently of OAuth. The package depends on product contracts for grants and consent mapping (`mcp:use` onto the product grant). Defaults evolved from off-by-default (attack-surface caution while signing keys were manual) to on when managed signing keys removed that barrier; an explicit off still disables OAuth.

## Alternatives considered

- Extract only after a second product copied the code: superseded; identical security code must not be copied at all.
- Environment-only kill switch: rejected; operators toggle from admin settings, and the package re-reads the binding per request.

## Consequences

Products bind the switch and grant store before serving OAuth. Discovery and registration endpoints stay behind that gate.

## Links

- Related: [0001 Laravel-native MCP authorization server package](0001-laravel-native-mcp-authorization-server-package.md)
