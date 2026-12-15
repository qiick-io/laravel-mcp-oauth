# 0003 Standard oauth table names

## Status

Accepted

## Date

2026-11-22

## Context

Draft schemas briefly used an `mcp_oauth_` prefix to avoid colliding with one product's existing PAR table. That would have taught every other install non-standard names.

## Decision

Package tables use standard `oauth_*` names that do not collide with Passport's tables (`oauth_auth_codes`, `oauth_access_tokens`, `oauth_refresh_tokens`, `oauth_clients`, `oauth_device_codes`). Examples include `oauth_client_metadata`, `oauth_blocked_redirect_hosts` and `oauth_consent_records`. Config, commands and publish tags keep the `mcp-oauth` namespace. Products adapt their own pre-release tables when needed.

## Alternatives considered

- Keep an `mcp_oauth_` prefix everywhere: rejected; base packages prefer standard names.
- Alter Passport tables: rejected; upstream upgrades own those tables.

## Consequences

Reference schema and checks list every package table and confirm none is a Passport table. Released products never rename in a way that loses data.

## Links

- Fleet: [Fleet core schema](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0005-fleet-core-schema.md)
