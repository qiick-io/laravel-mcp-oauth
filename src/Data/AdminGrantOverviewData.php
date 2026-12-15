<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

/** Public grant summaries and tenant-scoped counts for the admin tab.
 *
 * @api
 */
final readonly class AdminGrantOverviewData
{
    /**
     * @param  list<array{id: string, userId: string, clientId: string, status: 'active'|'revoked', scopes: list<string>, authorizedAt: ?string, revokedAt: ?string, revocationReason: ?string}>  $grants
     * @param  int  $total  number of rows matching all the filters, without pagination
     * @param  int  $active  active rows matching the organisation and user/client filters
     * @param  int  $revoked  revoked rows matching the organisation and user/client filters
     */
    public function __construct(public array $grants, public int $total, public int $active, public int $revoked) {}
}
