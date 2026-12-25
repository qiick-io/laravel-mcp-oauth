### Fixed

- **`RevokeConnectedAppAction::execute()`** throws `AuthorizationException` for a
  grant that is not the given user's own. It used to revoke it and record the
  user as the one who revoked their own grant, unless the caller had checked.
