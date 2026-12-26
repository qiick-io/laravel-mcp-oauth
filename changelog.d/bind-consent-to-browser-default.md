### Changed

- **Consent is bound to the browser by default.** `mcp-oauth.bind_consent_to_browser` now defaults to `true`: the first `GET /oauth/authorize` redirects to a continuation and sets the `__Host-mcp-oauth-consent` cookie, which every consent step then requires. A product that set the key changes nothing.

### Upgrade notes

- A product that never set `bind_consent_to_browser` gets the binding. Set it to `false` only for a plain-HTTP localhost issuer. See [UPGRADING](UPGRADING.md#consent-is-bound-to-the-browser-by-default).
