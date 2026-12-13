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
 * A Connected apps revoke writes the product's GrantStoreContract first and
 * its entry after the token changes. A sink failure rolls back a store on
 * Passport's connection with the rest. A store that commits on its own keeps
 * the grant revoked; the package committed an operation row
 * (`oauth_pending_revocations`) before the grant write, completes the revoke
 * from it at once and, should that fail too, in mcp-oauth:complete-revocations,
 * so the revoked grant still gets exactly one entry, with the operation's
 * `operation_id`. Two concurrent revokes of one grant record one entry. RFC 7009
 * still writes the grant last, after its entry.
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
