<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

/**
 * The instance administrator's MCP OAuth setting, the only on/off switch:
 * there is no environment kill switch. Until a product binds it, OAuth stays
 * off and mcp-oauth:check says so. Read on every request; never cached by
 * the package.
 *
 * @api
 */
interface AdminSwitchContract
{
    /** Return true when the setting is unset and false (not throw) if its store cannot be read. */
    public function isEnabled(): bool;
}
