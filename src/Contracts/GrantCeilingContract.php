<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Qiick\McpOAuth\Data\ConsentDecisionData;

/** Connects product consent to Access's governed ceiling issuance.
 *
 * @api
 */
interface GrantCeilingContract
{
    /**
     * Provision a dedicated ceiling for the approved choices and return its principal ID.
     * Runs within the Passport transaction. Use Access's governed issuance actions.
     * Owner-equivalence requires explicit approval or protected provisioning.
     */
    public function issue(ConsentDecisionData $decision, string $principalId): string;

    /**
     * Read persisted Access grants in the approval transaction. A different
     * role, scope, resource or owner-equivalence decision must fail verification.
     */
    public function isCeilingForDecision(ConsentDecisionData $decision, string $ceilingPrincipalId): bool;

    /** Resolve the verified organisation of a denial from server context. Null means installation scope. */
    public function organisationForDenial(Request $request, Authenticatable $user): ?string;
}
