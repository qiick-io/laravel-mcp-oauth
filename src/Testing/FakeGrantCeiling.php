<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Testing;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use LogicException;
use Qiick\McpOAuth\Contracts\GrantCeilingContract;
use Qiick\McpOAuth\Data\ConsentDecisionData;

/** Uses a ceiling principal seeded by the product's Access fixtures and records its consent decision.
 *
 * @api
 */
final class FakeGrantCeiling implements GrantCeilingContract
{
    /** @var array<string, ConsentDecisionData> */
    public array $decisionsByCeilingPrincipalId = [];

    public function __construct(
        public ?string $ceilingPrincipalId = null,
        public ?string $denialOrganisationId = null,
    ) {}

    public function issue(ConsentDecisionData $decision, string $principalId): string
    {
        $ceilingPrincipalId = $this->ceilingPrincipalId ?? throw new LogicException('Seed an Access ceiling and set its ID on FakeGrantCeiling.');
        $this->decisionsByCeilingPrincipalId[$ceilingPrincipalId] = $decision;

        return $ceilingPrincipalId;
    }

    public function isCeilingForDecision(ConsentDecisionData $decision, string $ceilingPrincipalId): bool
    {
        return ($this->decisionsByCeilingPrincipalId[$ceilingPrincipalId] ?? null) === $decision;
    }

    public function organisationForDenial(Request $request, Authenticatable $user): ?string
    {
        return $this->denialOrganisationId;
    }
}
