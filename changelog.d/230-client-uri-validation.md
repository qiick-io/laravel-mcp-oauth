### Fixed

- **OAuth client registration.** Client metadata and redirect URIs reject raw control and invisible formatting characters. URI validation also rejects out-of-range ports, repeated trailing dots, and trailing dots on loopback hosts (#230).
