<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Testing;

use Illuminate\Http\Request;
use Qiick\McpOAuth\Contracts\GrantAuthorizerContract;
use Qiick\McpOAuth\Data\AuthorizationDecisionData;
use Qiick\McpOAuth\Data\GrantRecordData;

/**
 * {@see GrantAuthorizerContract} that answers the decision it was given (allow by
 * default) and records the grants it was asked about.
 *
 * @api
 */
final class FakeGrantAuthorizer implements GrantAuthorizerContract
{
    /** @var list<GrantRecordData> */
    public array $authorizedGrants = [];

    public AuthorizationDecisionData $decision;

    public function __construct(?AuthorizationDecisionData $decision = null)
    {
        $this->decision = $decision ?? AuthorizationDecisionData::allow();
    }

    public function authorize(Request $request, GrantRecordData $grant): AuthorizationDecisionData
    {
        $this->authorizedGrants[] = $grant;

        return $this->decision;
    }
}
