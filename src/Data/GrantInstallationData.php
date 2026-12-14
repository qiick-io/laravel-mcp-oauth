<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

/**
 * The installation and key thumbprint approved for one Companion account.
 * The organisation comes from the trusted consent choice for that account.
 *
 * @api
 */
final readonly class GrantInstallationData
{
    /** @internal Carries only a validated, server-owned authorization request. */
    public const string REQUEST_ATTRIBUTE = 'mcp_oauth_grant_installation';

    public function __construct(
        public string $installId,
        /** Algorithm-tagged RFC 7638 thumbprint. The current format is sha256:<base64url>. */
        public string $keyThumbprint,
        public ?string $organisationId = null,
    ) {}

    public function hasSameAccountAs(self $installation): bool
    {
        return $this->installId === $installation->installId && $this->organisationId === $installation->organisationId;
    }
}
