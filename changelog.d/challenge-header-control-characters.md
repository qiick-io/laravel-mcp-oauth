### Security

- **`/mcp` challenge.** A line break or NUL in a product-supplied `error_description` or `scope` becomes a space in `WWW-Authenticate`, so the value stays on one header line.
