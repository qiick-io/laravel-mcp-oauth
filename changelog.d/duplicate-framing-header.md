### Fixed

- **Consent page:** the authorization routes send `frame-ancestors 'none'` once. The
  package repeated the policy that laravel/mcp already adds to these routes.
- **OAuth off:** `/oauth/authorize` answers exactly like a missing path. Its 404 no
  longer carries the framing headers.
