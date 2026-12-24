### Added

- **Connected apps API.** `ConnectedAppsService` and `RevokeConnectedAppAction` are
  public, so a product can render its own Connected apps page without internal
  classes. `ConnectedAppsService::pendingRevocationsOf()` tells which grants have
  a revocation in progress. See
  [Connected apps pages of your own](docs/public-api.md#connected-apps-pages-of-your-own).
