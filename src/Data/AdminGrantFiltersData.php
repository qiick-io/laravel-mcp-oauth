<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

/** Validated filters for a paginated organisation grant overview. User and client are public UUIDs.
 *
 * @api
 */
final readonly class AdminGrantFiltersData
{
    /** @param  'active'|'revoked'|null  $status */
    public function __construct(
        public ?string $status,
        public ?string $user,
        public ?string $client,
        public int $page,
    ) {}

    public static function pageSize(): int
    {
        return 50;
    }

    /** Bound the offset a product adapter is asked to fetch. */
    public static function maximumPage(): int
    {
        return 1000;
    }
}
