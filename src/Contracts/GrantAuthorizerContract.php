<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

use Illuminate\Http\Request;
use Qiick\McpOAuth\Data\AuthorizationDecisionData;
use Qiick\McpOAuth\Data\GrantRecordData;

/**
 * Use-time entitlement for an OAuth grant.
 *
 * @api
 */
interface GrantAuthorizerContract
{
    public function authorize(Request $request, GrantRecordData $grant): AuthorizationDecisionData;
}
