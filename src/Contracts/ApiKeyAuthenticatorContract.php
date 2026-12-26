<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

use Illuminate\Http\Request;
use SensitiveParameter;

/**
 * The product's API-key authenticator, so both authentication paths share one selection algorithm.
 *
 * @api
 */
interface ApiKeyAuthenticatorContract
{
    /**
     * True when the token has the product's API-key shape (`ext_…`, `ek_…`, …).
     */
    public function isApiKeyShaped(#[SensitiveParameter] string $bearer): bool;

    /**
     * Authenticates and authorises an API key for /mcp; throws the product's
     * 401/403.
     */
    public function authenticate(Request $request, #[SensitiveParameter] string $bearer): object;
}
