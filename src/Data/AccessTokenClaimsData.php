<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

use InvalidArgumentException;

/**
 * The RFC 9068 §2.2 claims an access token carries beyond Passport's own,
 * fixed when the token is created at the token endpoint.
 *
 * @internal
 */
final readonly class AccessTokenClaimsData
{
    /** @var non-empty-string */
    public string $issuer;

    /** @var non-empty-string */
    public string $audience;

    /** @var non-empty-string */
    public string $subject;

    /** @var non-empty-string The client's wire identifier, a URL for CIMD and Companion clients. */
    public string $clientId;

    public function __construct(string $issuer, string $audience, string $subject, string $clientId)
    {
        // An empty APP_URL would give an `iss` no resource server can match.
        if ($issuer === '' || $audience === '' || $subject === '' || $clientId === '') {
            throw new InvalidArgumentException('An MCP access token needs an issuer, an audience, a subject and a client.');
        }

        $this->issuer = $issuer;
        $this->audience = $audience;
        $this->subject = $subject;
        $this->clientId = $clientId;
    }
}
