<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

use Qiick\McpOAuth\Data\GrantRecordData;

/**
 * Optional bulk lookup for the consent retention sweep.
 *
 * @api
 */
interface BatchGrantLookupContract extends GrantStoreContract
{
    /**
     * Read the requested public grant IDs together from the primary.
     * The sweep sends at most 1,000 distinct IDs per call.
     * Include active and revoked grants with the same fresh state as find().
     * Omit missing grants and key each returned record by its requested ID.
     * The sweep confirms missing entries with find().
     *
     * @param  list<string>  $grantIds
     * @return array<string, GrantRecordData>
     */
    public function findMany(array $grantIds): array;
}
