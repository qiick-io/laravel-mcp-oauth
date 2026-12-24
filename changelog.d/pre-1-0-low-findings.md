### Changed

- **`mcp-oauth:check`** fails while OAuth is on and `passport.guard` is not a
  session guard, which made the authorization page answer 500. It warns about
  the `array` cache store, with which no consent can be approved, and about
  upper case in the scheme or host of `APP_URL`.
- **`mcp_path`** with a dot segment such as `../admin` is refused at boot.

### Fixed

- **Erasure and export** refuse an empty or whitespace-padded user key instead of
  returning a report with no rows.
- **README:** the install steps name the Access wiring that `composer require`
  needs, and say when `mcp-oauth:check` exits 1 while OAuth is off.
