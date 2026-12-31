<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Qiick\McpOAuth\Data\BlockedRedirectHostData;

/**
 * Holds reads shared by MCP authentication steps. The middleware attaches it
 * to the current request, so long-lived guards and Passport servers retain no snapshot.
 *
 * @internal
 */
final class McpRequestMemoService
{
    /** @var list<BlockedRedirectHostData>|null */
    public ?array $blockedHosts = null;

    /** @var non-empty-list<string>|null Verification PEMs only, never the private key. */
    public ?array $publicKeys = null;

    public static function current(): ?self
    {
        $memo = app()->bound('request') ? request()->attributes->get(self::class) : null;

        return $memo instanceof self ? $memo : null;
    }
}
