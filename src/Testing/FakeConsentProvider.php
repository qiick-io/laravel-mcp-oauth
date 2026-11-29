<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Testing;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Qiick\McpOAuth\Contracts\ConsentProviderContract;
use Qiick\McpOAuth\Data\ClientInfoData;
use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Data\ConsentOptionsData;

/**
 * {@see ConsentProviderContract} with fixed options for package tests and product
 * fakes. Records every client it was asked about and every decision it
 * validated; an optional rejector closure plays the product's own refusal.
 *
 * @api
 */
final class FakeConsentProvider implements ConsentProviderContract
{
    /** @var list<ClientInfoData> */
    public array $askedClients = [];

    /** @var list<ConsentDecisionData> */
    public array $validatedDecisions = [];

    /**
     * @param  (Closure(ConsentDecisionData): void)|null  $rejectDecision  throws to refuse
     */
    public function __construct(
        private readonly ConsentOptionsData $consentOptions,
        private readonly ?Closure $rejectDecision = null,
    ) {}

    public function options(Request $request, Authenticatable $user, ClientInfoData $client): ConsentOptionsData
    {
        $this->askedClients[] = $client;

        return $this->consentOptions;
    }

    public function validate(Request $request, Authenticatable $user, ConsentDecisionData $decision): void
    {
        $this->validatedDecisions[] = $decision;

        if ($this->rejectDecision !== null) {
            ($this->rejectDecision)($decision);
        }
    }
}
