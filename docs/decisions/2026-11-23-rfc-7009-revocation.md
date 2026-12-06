# 2026-11-23: What an RFC 7009 revocation revokes

**Decided by:** the maintainer.

**Decision.**

- **A refresh token:** every access and refresh token of its family, and the product grant, with `RevocationReason::Client`. RFC 7009 §2.1 says the server should invalidate the tokens based on the same grant, and a grant with no usable credential is dead anyway.
- **An access token:** that token and the refresh tokens issued with it (RFC 7009 §2.1 allows it); the grant stays.
- Refresh tokens invalidated this way are deleted. A later presentation is unknown and never counts as reuse, so a client's own revocation never triggers a theft signal.
- A valid, authenticated request always gets an empty 200, also for an unknown, expired or foreign token (RFC 7009 §2.2), so the endpoint is not a token oracle. A malformed request is still a 400 and failed client authentication a 401 (RFC 7009 §2.2.1).

**Why.** Revoking one access token and its paired refresh tokens leaves the grant and any other token pairs in place. A client disconnect uses refresh-token revocation to retire the grant and its token family.
