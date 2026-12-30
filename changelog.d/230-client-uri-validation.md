### Fixed

- **OAuth client registration.** Client metadata and redirect URIs reject raw spaces, control characters, invisible formatting characters, ports outside 1–65535, ports with leading zeroes, repeated trailing dots, and trailing dots on loopback hosts (#230).

### Upgrade notes

- Stored clients with a redirect URI that fails the stricter parsing are treated as blocked. For example, a loopback redirect such as `http://localhost.:8080/` now blocks the client.
