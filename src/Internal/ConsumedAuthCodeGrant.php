<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

/**
 * Carries the verified grant selected by an authorization code exchange or
 * refresh to BindAccessTokenAction. A concurrent consent cannot switch the
 * token to another grant. The instance is scoped to one request.
 *
 * @internal
 */
final class ConsumedAuthCodeGrant
{
    private ?string $grantId = null;

    public function record(string $grantId): void
    {
        $this->grantId = $grantId;
    }

    public function grantId(): ?string
    {
        return $this->grantId;
    }

    /** A later mint must supply its own verified grant. */
    public function take(): ?string
    {
        $grantId = $this->grantId;
        $this->grantId = null;

        return $grantId;
    }
}
