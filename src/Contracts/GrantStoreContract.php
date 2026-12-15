<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;

/**
 * Product-owned grant rows. Ids are public UUID strings.
 *
 * @api
 */
interface GrantStoreContract
{
    /**
     * A fresh read of committed state, from the primary, never cached or
     * memoised: the package reads a grant again right after binding a token
     * to catch a concurrent revocation (BindAccessTokenAction).
     *
     * A revoked grant carries the reason its revoke() was given (GrantRecordData::$revocationReason):
     * completing a Connected apps revoke, the package records it only for a grant revoked with the
     * operation's reason (`user` or `expired`), and none for a grant without one.
     */
    public function find(string $grantId): ?GrantRecordData;

    /**
     * In one transaction with a row lock: revoke the active grant for
     * (client, user, organisation) in place, then create and return the new one. The package
     * revokes Passport credentials afterwards.
     *
     * Use the decision's verified organisation UUID. Null is installation scope.
     * Use the Passport connection so the product row and Access binding commit together.
     *
     * Products that register extra protected resources persist the decision's
     * immutable resource-to-scope pairs on the grant and return them on reads.
     */
    public function replace(ConsentDecisionData $decision): GrantRecordData;

    /**
     * Idempotent: revoking a revoked or missing grant changes nothing and
     * returns false. Returns true only when this call moved the grant from
     * active to revoked, decided atomically by the write itself (a
     * conditional update's row count, say), never by an earlier read: Connected
     * apps records its entry only for a transition it made, so a concurrent
     * revoke or erasure that won gets no second entry.
     *
     * Connected apps calls it first in a transaction on Passport's connection,
     * right after the client's lock and the check of its claim on the grant's
     * operation, before it writes any binding, token, code or audit entry. So a product that locks
     * its grant rows and then deletes Passport rows (an account erasure) takes
     * the shared rows in the same order and never deadlocks with it. A store
     * on that connection rolls back with the rest, and the revoke can simply
     * be retried. One that commits on its own keeps the grant revoked when a
     * later step fails: the package revokes the tokens at once and completes
     * the bindings and the audit entry from the operation it claimed before
     * the call (`oauth_pending_revocations`), in a new transaction and, should
     * that fail too, in mcp-oauth:complete-revocations. A revoked grant is
     * never un-revoked. The same connection keeps all of it in one commit.
     *
     * RFC 7009 refresh revocation and refresh-token or authorization-code
     * reuse take the same order: client metadata (or its fallback lock
     * row), product grant, binding, then Passport writes. RFC 7009
     * records its audit entry and deletes the refresh row in one Passport
     * transaction. If a separate store commits first, a retry of the
     * still-present refresh token completes that bookkeeping.
     */
    public function revoke(string $grantId, ?string $actorIdentifier, RevocationReasonEnum $reason): bool;

    /**
     * Revoke every active grant of the client, with the reason the package
     * gives (`Admin` when an operator blocks the client). Idempotent like
     * revoke().
     *
     * The package calls it first in a transaction on Passport's connection,
     * right after the client's metadata lock and before it writes any Passport
     * row (client block, organisation reassignment, CIMD sweep). So a product
     * that locks its grant rows and then deletes Passport rows (an account
     * erasure) takes the shared rows in the same order and never deadlocks with
     * it. A store that commits on its own may leave the grants revoked when a
     * later step fails; that fails closed, and a retry completes the rest.
     */
    public function revokeAllForClient(string $clientId, ?string $actorIdentifier, RevocationReasonEnum $reason): void;

    /**
     * Retention: delete the grants revoked before the
     * cutoff (90 days ago by default) and return how many went. The product
     * may keep rows it holds for its own reasons, such as a legal hold; the
     * package never decides that.
     */
    public function purgeRevokedBefore(\DateTimeImmutable $cutoff): int;

    /**
     * @param  list<string>  $clientIds
     * @return list<string> those with any grant ever (revoked included)
     */
    public function everAuthorized(array $clientIds): array;

    /**
     * @return list<GrantRecordData> active grants of this user (Connected apps). For account-wide revocation, read the primary across all of the user's organisations.
     */
    public function activeForUser(Authenticatable $user): array;

    /**
     * Internal key written to the token binding column (may be the product PK
     * and never leaves the database). Its string value also resolves the
     * grant through find(), so an existing token retains its exact grant.
     */
    public function bindingKey(GrantRecordData $grant): string|int;
}
