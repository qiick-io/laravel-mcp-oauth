<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Qiick\McpOAuth\Data\AdminGrantFiltersData;
use Qiick\McpOAuth\Data\AdminGrantOverviewData;
use Qiick\McpOAuth\Data\GrantRecordData;

/** Gives the package the product's organisation policy and its tenant-scoped grant projection.
 *
 * @api
 */
interface AdminGrantOversightContract
{
    /** Check the actor's current grant-administration permission in this exact organisation. */
    public function canManageOrganisation(Authenticatable $actor, string $organisationId): bool;

    /** Scope the rows and all counts to the organisation before applying any client or user filter. */
    public function forOrganisation(string $organisationId, AdminGrantFiltersData $filters): AdminGrantOverviewData;

    /** Primary read of this specific grant in the organisation, using the grant's ownership. */
    public function findInOrganisation(string $organisationId, string $grantId): ?GrantRecordData;

    /** Return true for a super-administrator or if the subject's status cannot be established. */
    public function isProtectedUser(string $userIdentifier): bool;
}
