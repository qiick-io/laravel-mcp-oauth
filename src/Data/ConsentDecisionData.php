<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

/**
 * What the user approved. Product permissions and protocol resource scopes
 * are recorded independently.
 *
 * @api
 */
final readonly class ConsentDecisionData
{
    /**
     * @param  list<string>  $scopes
     * @param  list<string>  $resources
     * @param  array<string, scalar|null>  $attributes
     * @param  string|null  $resource  the MCP resource the grant is for (RFC 8707)
     * @param  string|null  $consentVersion  the version of the consent text the product showed
     * @param  string|null  $locale  the locale the page was shown in
     * @param  array<string, string>  $resourceScopes  approved audience to wire scope pairs, empty for legacy MCP grants
     * @param  list<string>  $sensitiveScopes  explicitly selected sensitive product scopes, in canonical order
     */
    public function __construct(
        public string $clientId,
        public string $userIdentifier,
        public string $redirectUri,
        public array $scopes,
        public ?string $role,
        public array $resources,
        public bool $hasAllResources,
        public array $attributes = [],
        public ?string $resource = null,
        public ?string $consentVersion = null,
        public ?string $locale = null,
        public array $resourceScopes = [],
        public ?GrantInstallationData $installation = null,
        public ?string $organisationId = null,
        public array $sensitiveScopes = [],
    ) {}
}
