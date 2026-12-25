### Fixed

- **Failed refresh.** A refresh is one database transaction now. A lock wait
  timeout, a deadlock or a lost connection halfway used to leave the old tokens
  revoked with nothing issued, so the client's retry counted as reuse and
  revoked the whole grant. The old pair now stays valid and the retry works.
  A refresh token presented again after a refresh that succeeded is still reuse.
- **`POST /oauth/token`** answers 503 `temporarily_unavailable` as JSON instead
  of the framework's 500 when the database fails while it issues tokens.

### Upgrade notes

- Listeners of Passport's `AccessTokenCreated`, `AccessTokenRevoked` and
  `RefreshTokenCreated` now run inside the refresh transaction. Dispatch queued
  jobs from them with `afterCommit()`. Update monitoring that expects the 500.
