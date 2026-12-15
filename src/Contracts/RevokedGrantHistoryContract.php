<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

use DateTimeImmutable;
use Illuminate\Contracts\Auth\Authenticatable;
use Qiick\McpOAuth\Data\GrantRecordData;

/** Optional extension of a product's grant store for Connected apps history.
 *
 * @api
 */
interface RevokedGrantHistoryContract extends GrantStoreContract
{
    /** @return list<GrantRecordData> the user's revoked grants newer than the cutoff, newest first */
    public function revokedForUserSince(Authenticatable $user, DateTimeImmutable $cutoff): array;
}
