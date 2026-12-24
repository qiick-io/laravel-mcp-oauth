### Fixed

- **Cache store down:** register, authorize, token, revoke and `/mcp` answer 503
  `temporarily_unavailable` instead of 500 while the cache store is unreachable. The
  failure is reported to the application's exception handler.
