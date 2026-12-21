<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

/**
 * The product's MCP OAuth setting. The product supplies its default and the
 * administrator can override it. The package resolves the binding on every
 * read so changes apply without restarting workers.
 *
 * @api
 */
interface AdminSwitchContract
{
    /** Return the stored choice or the product default when unset. Return false when unreadable. */
    public function isEnabled(): bool;
}
