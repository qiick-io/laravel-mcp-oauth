<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Events;

use DateTimeImmutable;

/**
 * Dispatched after `mcp-oauth:purge-revoked` deleted what was past the
 * 90-day retention. Counts and the cutoff only.
 *
 * @api
 */
final readonly class McpRevokedRecordsPurgedEvent
{
    public function __construct(
        public int $clientCount,
        public int $grantCount,
        public int $consentRecordCount,
        public DateTimeImmutable $cutoff,
    ) {}
}
