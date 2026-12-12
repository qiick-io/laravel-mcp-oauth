<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Qiick\McpOAuth\Contracts\AdminSwitchContract;

/**
 * Stands in for AdminSwitchContract while the product has not bound it: always off.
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
