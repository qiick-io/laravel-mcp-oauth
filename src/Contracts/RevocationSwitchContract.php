<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

/**
 * The instance administrator's setting for RFC 7009 token revocation (`POST oauth/revoke`
 * and the `revocation_endpoint` metadata). Bind it to an audited, permission-checked product
 * setting: there is no environment switch. Unbound, the package reads
 * `mcp-oauth.revocation_enabled` (default on). Resolved on every request, never cached; a
 * throwing binding reads as on, so clients can still revoke their tokens.
 *
 * @api
 */
interface RevocationSwitchContract
{
    public function isEnabled(): bool;
}
