<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Testing;

use Qiick\McpOAuth\Contracts\AdminSwitchContract;
use RuntimeException;

/**
 * Test double for {@see AdminSwitchContract}. Set `$storeIsUnreadable` to simulate a
 * store that cannot be read: {@see enabled()} returns false and does not throw.
 * Set `$throwsOnRead` to simulate an unreadable switch that leaves OAuth off.
 *
 * @api
 */
final class FakeAdminSwitch implements AdminSwitchContract
{
    public function __construct(
        private readonly bool $isEnabled = false,
        private readonly bool $storeIsUnreadable = false,
        private readonly bool $throwsOnRead = false,
    ) {}

    public function isEnabled(): bool
    {
        if ($this->throwsOnRead) {
            throw new RuntimeException('Admin switch store failed.');
        }

        if ($this->storeIsUnreadable) {
            return false;
        }

        return $this->isEnabled;
    }
}
