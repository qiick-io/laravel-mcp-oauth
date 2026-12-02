<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Testing;

use Illuminate\Http\Request;
use Qiick\McpOAuth\Contracts\GrantAuthorizerContract;
use Qiick\McpOAuth\Data\AuthorizationDecisionData;
use Qiick\McpOAuth\Data\GrantOperationData;
use Qiick\McpOAuth\Data\GrantRecordData;

/**
 * {@see GrantAuthorizerContract} that answers the decision it was given (allow by
 * default) and records the grants and operations it was asked about.
 *
 * @api
 */
final class FakeGrantAuthorizer implements GrantAuthorizerContract
{
    /** @var list<GrantRecordData> */
    public array $authorizedGrants = [];

    /** @var list<GrantOperationData> */
    public array $requestedOperations = [];

    public AuthorizationDecisionData $decision;

    public function __construct(?AuthorizationDecisionData $decision = null)
    {
        $this->decision = $decision ?? AuthorizationDecisionData::allow();
    }

    public function authorize(Request $request, GrantRecordData $grant, GrantOperationData $requestedOperation): AuthorizationDecisionData
    {
        $this->authorizedGrants[] = $grant;
        $this->requestedOperations[] = $requestedOperation;

        return $this->decision;
    }
}
