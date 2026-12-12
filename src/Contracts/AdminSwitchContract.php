<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

/**
 * The instance administrator's MCP OAuth setting, the only on/off switch:
 * there is no environment kill switch. OAuth is on by default: unbound counts
 * as on (mcp-oauth:check asks for the binding), and only an explicit off or an
 * unreadable store turns it off. Resolved from the container on every read;
 * never cached by the package.
 *
 * @api
 */
interface AdminSwitchContract
{
    /** Return true when the setting is unset and false (not throw) if its store cannot be read. */
    public function isEnabled(): bool;
}
