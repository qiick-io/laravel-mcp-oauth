# Docs

`qiick/laravel-mcp-oauth` is an OAuth authorization server for `laravel/mcp`
endpoints in qiick Laravel products: consent plumbing, governed dynamic client
registration, redirect URI rules, refresh-token family revocation, RFC 6750
errors and `/mcp` Bearer authentication — built on Passport and `laravel/mcp`.

## Tutorials

- [Installation and quick start](../README.md) — install the package, bind the
  product adapters and register `McpOAuthRoutes`.

## How-to guides

- [Consent page](consent-page.md) — build the OAuth consent UI.
- [Audit](audit.md) — audit consent and grant decisions.
- [Security checklist](security-checklist.md) — harden an MCP OAuth deployment.

## Reference

- [Public API](public-api.md) — the `@api` surface and the deprecation policy.
- [Reference schema](reference-schema.md) — the package tables and columns.
- [Dependencies](dependencies.md) — the `composer.json` require tree.

## Explanation

- [Design decisions](decisions/) — dated decisions about scope and the 1.0 gaps.
