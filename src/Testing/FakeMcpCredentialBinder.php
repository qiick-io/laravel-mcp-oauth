<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Testing;

use Illuminate\Http\Request;
use Qiick\McpOAuth\Contracts\McpCredentialBinderContract;
use Qiick\McpOAuth\Data\GrantRecordData;

/**
 * In-memory {@see McpCredentialBinderContract}: records what each authentication path bound and
 * puts it on the request as `mcp_credential`.
 *
 * @api
 */
final class FakeMcpCredentialBinder implements McpCredentialBinderContract
{
    /** @var list<object> */
    public array $boundApiKeys = [];

    /** @var list<GrantRecordData> */
    public array $boundGrants = [];

    public function bindApiKey(Request $request, object $apiKey): void
    {
        $this->boundApiKeys[] = $apiKey;
        $request->attributes->set('mcp_credential', $apiKey);
    }

    public function bindGrant(Request $request, GrantRecordData $grant): void
    {
        $this->boundGrants[] = $grant;
        $request->attributes->set('mcp_credential', $grant);
    }
}
