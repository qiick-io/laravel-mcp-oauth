### Security

- **Client registration.** `contacts`, `software_id` and `software_version` follow the client name's rule: a value with control or invisible formatting characters (a line break, a right-to-left override, a zero-width space) is refused with `invalid_client_metadata`. The consent page shows these self-asserted values in its Advanced section.
