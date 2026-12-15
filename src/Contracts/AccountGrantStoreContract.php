<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Qiick\McpOAuth\Data\GrantRecordData;

/** Enables account security revocation for a grant store with a primary, account-wide read.
 *
 * @api
 */
interface AccountGrantStoreContract extends GrantStoreContract
{
    /** @return list<GrantRecordData> all active grants of this account across organisations and installations */
    public function activeAcrossOrganisationsForUser(Authenticatable $user): array;
}
