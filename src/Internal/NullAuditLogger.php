<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Illuminate\Contracts\Auth\Authenticatable;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;

/**
 * The {@see AuditLoggerContract} the package binds until the product binds its own
 * sink: audit is optional, so the package writes its entries either way and
 * this one drops them.
 *
 * @internal
 */
final class NullAuditLogger implements AuditLoggerContract
{
    public function record(string $event, ?Authenticatable $causer, ?string $grantId, array $properties): void {}
}
