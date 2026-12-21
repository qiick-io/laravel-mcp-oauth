<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

/**
 * The instance administrator's MCP OAuth setting. OAuth requires an explicit
 * opt-in through this binding. The package resolves it from the container on
 * every read so an administrator's changes apply without restarting workers.
 *
 * @api
 */
interface AdminSwitchContract
{
    /** Return true only after an administrator enables OAuth. Return false when unset or unreadable. */
    public function isEnabled(): bool;
}
