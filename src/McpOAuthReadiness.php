<?php

declare(strict_types=1);

namespace Qiick\McpOAuth;

/**
 * Readiness probe values products plug into their own /up endpoint.
 * Empty while OAuth is off; reports the issuer (APP_URL) and passport_keys
 * only while enabled, so an invalid APP_URL does not hide behind ok keys.
 *
 * @api
 */
final class McpOAuthReadiness
{
    public function __construct(
        private readonly McpOAuthServer $server,
    ) {}

    /**
     * @return array<string, 'ok'|'fail'>
     */
    public function checks(): array
    {
        if (! $this->server->isConfiguredEnabled()) {
            return [];
        }

        return [
            'issuer' => $this->server->hasAbsoluteIssuer() ? 'ok' : 'fail',
            'passport_keys' => $this->server->hasPassportKeys() ? 'ok' : 'fail',
        ];
    }
}
