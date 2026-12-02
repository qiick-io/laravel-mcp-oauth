<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

use Illuminate\Http\Request;
use Qiick\McpOAuth\Data\GrantRecordData;

/**
 * Binds the resolved credential to the request identically for both authentication paths.
 *
 * @api
 */
interface McpCredentialBinderContract
{
    public function bindApiKey(Request $request, object $apiKey): void;

    /** Carry the verified binding into Access for every protected tool operation. */
    public function bindGrant(Request $request, GrantRecordData $grant): void;
}
