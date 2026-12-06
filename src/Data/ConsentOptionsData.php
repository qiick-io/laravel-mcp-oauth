<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

/**
 * Typed consent vocabulary offered to the user for one client.
 *
 * @api
 */
final readonly class ConsentOptionsData
{
    /**
     * @param  list<ConsentOptionData>  $scopes
     * @param  list<ConsentOptionData>  $roles
     * @param  list<ConsentOptionData>  $resources
     * @param  list<string>  $notices
     * @param  list<ConsentOptionData>  $organisations  tenants the grant may belong
     *                                                  to; with more than one the
     *                                                  user must pick one by UUID
     * @param  string|null  $consentVersion  the version of the consent text, recorded with the decision
     */
    public function __construct(
        public array $scopes,
        public array $roles,
        public array $resources,
        public bool $isResourceSelectionRequired,
        public bool $canGrant,
        public array $notices = [],
        public array $organisations = [],
        public ?string $consentVersion = null,
    ) {}
}
