### Security

- Protect OAuth signing keys, pending consent and revocation data, and test credential histories from diagnostic dumps, serialization, exception traces, and logs.

### Upgrade notes

- Read `$page->authToken` explicitly when building custom consent form props. Generic JSON encoding omits it.
