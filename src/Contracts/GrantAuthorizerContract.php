<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

use Illuminate\Http\Request;
use Qiick\McpOAuth\Data\AuthorizationDecisionData;
use Qiick\McpOAuth\Data\GrantRecordData;

/**
 * Use-time entitlement for an OAuth grant with its verified Access binding.
 *
 * @api
 */
interface GrantAuthorizerContract
{
    /** The result must also satisfy the live Access perimeter for the requested resource operation. */
    public function authorize(Request $request, GrantRecordData $grant): AuthorizationDecisionData;
}
