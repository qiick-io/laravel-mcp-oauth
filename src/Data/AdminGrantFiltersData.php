<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

/** Validated filters for a paginated organisation grant overview. User and client are public UUIDs.
 *
 * @api
 */
final readonly class AdminGrantFiltersData
{
    public const int PAGE_SIZE = 50;

    /** @param  'active'|'revoked'|null  $status */
    public function __construct(
        public ?string $status,
        public ?string $user,
        public ?string $client,
        public int $page,
    ) {}
}
