<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

/**
 * The instance administrator's setting for first-party Companion clients. Bind it to an
 * audited, permission-checked product setting: there is no environment switch. Unbound, the
 * package reads `mcp-oauth.companion.enabled` (default off). Resolved on every read, never
 * cached; a throwing binding reads as off.
 *
 * @api
 */
interface CompanionSwitchContract
{
    public function isEnabled(): bool;
}
