<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Listeners;

use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Events\McpRefreshTokenReusedEvent;

/** Projects the existing post-commit refresh-reuse event into the product's activity sink.
 *
 * @api
 */
final class RecordRefreshTokenReuseListener
{
    public function __construct(private readonly AuditLoggerContract $auditLogger) {}

    public function handle(McpRefreshTokenReusedEvent $event): void
    {
        $this->auditLogger->record('oauth_refresh_token_reused', null, $event->grantId, [
            'client_id' => $event->clientId,
            'revoked_token_count' => $event->revokedTokenCount,
            ...($event->installId === null ? [] : ['install_id' => $event->installId]),
        ]);
    }
}
