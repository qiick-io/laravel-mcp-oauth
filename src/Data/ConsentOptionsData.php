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
        public ?string $workspaceName = null,
        public ?string $effectiveAccessUrl = null,
    ) {}

    /** @return list<string> the sensitive scope choices shown for this request, in canonical order */
    public function sensitiveScopes(): array
    {
        $sensitiveScopes = array_column(array_filter(
            $this->scopes, static fn (ConsentOptionData $scope): bool => $scope->isSensitive,
        ), 'value');
        sort($sensitiveScopes, SORT_STRING);

        return $sensitiveScopes;
    }

    /**
     * Preserve the user's grantability per level. In the product scope
     * vocabulary a write request also allows the user to select read.
     *
     * @param  list<string>  $requestedScopes
     */
    public function limitScopesTo(array $requestedScopes): self
    {
        if ($requestedScopes === []) {
            return $this;
        }

        $scopes = array_values(array_filter(
            $this->scopes,
            static fn (ConsentOptionData $scope): bool => in_array($scope->value, $requestedScopes, true)
                || (str_ends_with($scope->value, ':read')
                    && in_array(substr($scope->value, 0, -strlen('read')).'write', $requestedScopes, true)),
        ));

        return new self(
            scopes: $scopes,
            roles: $this->roles,
            resources: $this->resources,
            isResourceSelectionRequired: $this->isResourceSelectionRequired,
            canGrant: $this->canGrant,
            notices: $this->notices,
            organisations: $this->organisations,
            consentVersion: $this->consentVersion,
            workspaceName: $this->workspaceName,
            effectiveAccessUrl: $this->effectiveAccessUrl,
        );
    }
}
