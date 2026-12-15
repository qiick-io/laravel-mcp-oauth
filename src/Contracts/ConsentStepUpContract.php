<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;

/** Uses the product's browser step-up verifier for grant approval and administrator revocation.
 *
 * @api
 */
interface ConsentStepUpContract
{
    /**
     * Throw on impersonation or missing, stale or insufficient confirmation. The product owns
     * the authenticated session, eligible factors, credential generation and action-proof binding.
     */
    public function ensureConfirmed(Request $request, Authenticatable $user, string $purpose, string $target): void;
}
