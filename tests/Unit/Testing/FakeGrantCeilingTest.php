<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Testing\FakeGrantCeiling;
use Qiick\McpOAuth\Tests\Support\TestUser;

it('makes the seeded ceiling, recorded decision and denial organisation available to product tests', function (): void {
    $organisationId = 'c91dbe12-fe61-4d4a-9c20-7917fae798a1';
    $principalId = 'c91dbe12-fe61-4d4a-9c20-7917fae798a2';
    $ceilingPrincipalId = 'c91dbe12-fe61-4d4a-9c20-7917fae798a3';
    $decision = new ConsentDecisionData('client', '1', 'https://example.test', ['mcp:read'], 'editor', ['news'], false, organisationId: $organisationId);
    $differentDecision = new ConsentDecisionData('client', '1', 'https://example.test', ['mcp:read'], 'editor', ['news'], true, organisationId: $organisationId);
    $fake = new FakeGrantCeiling;
    $request = Request::create('/oauth/authorize');
    $user = new TestUser;

    expect($fake->organisationForDenial($request, $user))->toBeNull()
        ->and(fn () => $fake->issue($decision, $principalId))->toThrow(LogicException::class, 'Seed an Access ceiling and set its ID on FakeGrantCeiling.');

    $fake = new FakeGrantCeiling($ceilingPrincipalId, $organisationId);
    expect($fake->isCeilingForDecision($decision, $ceilingPrincipalId))->toBeFalse()
        ->and($fake->issue($decision, $principalId))->toBe($ceilingPrincipalId)
        ->and($fake->decisionsByCeilingPrincipalId)->toBe([$ceilingPrincipalId => $decision])
        ->and($fake->isCeilingForDecision($decision, $ceilingPrincipalId))->toBeTrue()
        ->and($fake->isCeilingForDecision($differentDecision, $ceilingPrincipalId))->toBeFalse()
        ->and($fake->organisationForDenial($request, $user))->toBe($organisationId);
});
