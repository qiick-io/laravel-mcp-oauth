<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Qiick\McpOAuth\Contracts\AdminSwitchContract;

/**
 * Default AdminSwitchContract while the product has not bound its own. Always off.
 *
 * @internal
 */
final class DisabledAdminSwitch implements AdminSwitchContract
{
    public function isEnabled(): bool
    {
        return false;
    }
}
