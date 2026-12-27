<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

use Qiick\McpOAuth\ClientMetadataUriGuard;

/**
 * Result of the single canonical redirect-URI parse used by every guard check
 * (registration, scheme, hostOf, blocklist, exact equality) and by
 * {@see ClientMetadataUriGuard}. Keeps those paths from
 * diverging. `isIpv6Literal` records whether the original host was bracketed.
 *
 * @internal
 */
final readonly class ParsedRedirectUriData
{
    public function __construct(
        public string $scheme,
        public ?string $normalizedHost,
        public ?int $port = null,
        public string $path = '',
        public ?string $query = null,
        public bool $isIpv6Literal = false,
    ) {}
}
