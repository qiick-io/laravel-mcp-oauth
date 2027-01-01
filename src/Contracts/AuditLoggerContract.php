<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Audit sink. Ids and hosts only; never token material.
 *
 * Failure semantics: the package calls record() inside
 * the database transaction of the change it describes, on the connection
 * that change writes (Passport's for grants, tokens and clients, the
 * package's for blocked hosts and consent evidence), and before the change's
 * event is dispatched. So:
 *
 * - a sink that writes on that connection commits or rolls back with the
 *   change, exactly once;
 * - a sink that throws rolls the change back, no event is dispatched, and
 *   the exception reaches the caller: no change is committed without its
 *   entry, and a retry starts from the state before it;
 * - a sink on another connection or outside the database (a queue, a log
 *   file) keeps an entry written before a later rollback; it should defer
 *   its write to the commit when that matters.
 *
 * A Connected apps revoke claims its grant's operation
 * (`oauth_pending_revocations`, one per grant, leased) before it writes the
 * product's GrantStoreContract, then writes the token changes and the entry
 * and deletes the operation in the same commit. A sink failure rolls back a
 * store on Passport's connection with the rest. A store that commits on its
 * own keeps the grant revoked: the package completes the revoke from the
 * operation at once or, once its lease ran out, in
 * mcp-oauth:complete-revocations, with an opaque `operation_id` UUID for the claim.
 *
 * Exactly one `oauth_grant_revoked` entry per Connected apps revoke holds for
 * a sink on Passport's connection (or an outbox on it): the entry commits with
 * the deletion of the operation. A sink on another connection or outside the
 * database can keep an entry from an attempt that rolled back and then see the
 * completion write it again: deduplicate on the grant id, as Connected apps
 * records one such entry per grant. A sink that defers its write to the
 * commit can lose the entry if it fails after it. Events follow the commit and
 * are dispatched at most once: a process stopping in between sends none.
 * RFC 7009 writes the grant first, then removes its refresh tokens and
 * writes the entry together. If the grant store committed independently
 * and the Passport transaction fails, the refresh row remains available
 * for a retry to finish the revocation.
 *
 * The admin switch writes the product's store through a closure; its entry
 * is recorded before that closure runs, in a transaction on the default
 * connection, so a failing sink leaves the store untouched.
 *
 * docs/audit.md maps each entry onto the 1.5 activity log names.
 *
 * @api
 */
interface AuditLoggerContract
{
    /**
     * @param  array<string, scalar|list<scalar>|null>  $properties
     */
    public function record(string $event, ?Authenticatable $causer, ?string $grantId, array $properties): void;
}
