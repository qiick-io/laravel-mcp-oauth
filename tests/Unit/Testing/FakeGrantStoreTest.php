<?php

declare(strict_types=1);

use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Data\GrantInstallationData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Testing\FakeGrantStore;
use Qiick\McpOAuth\Tests\Support\TestUser;

/** Seed a complete grant snapshot for the product adapter exercise. */
function fakeStoreGrant(
    string $identifier,
    string $clientId = 'client',
    string $userIdentifier = 'user',
    bool $isRevoked = false,
    ?GrantInstallationData $installation = null,
): GrantRecordData {
    return new GrantRecordData($identifier, $clientId, $userIdentifier, $isRevoked, ['read'], null, null, installation: $installation);
}

it('finds the newest active grant and retires it on renewed consent', function (): void {
    $store = new FakeGrantStore;
    $earlierGrant = fakeStoreGrant('earlier');
    $latestGrant = fakeStoreGrant('latest');
    $store->seed($earlierGrant);
    $store->seed($latestGrant);
    $store->seed(fakeStoreGrant('other-user', userIdentifier: 'other'));
    $store->seed(fakeStoreGrant('revoked', isRevoked: true));

    expect($store->activeFor('client', 'user'))->toBe($latestGrant);

    $decision = new ConsentDecisionData('client', 'user', 'https://app.example/callback', ['read'], 'reader', ['docs'], false);
    $replacement = $store->replace($decision);

    expect($store->find($latestGrant->id)?->isRevoked)->toBeTrue()
        ->and($store->activeFor('client', 'user'))->toBe($replacement)
        ->and($replacement->display)->toBe(['role' => 'reader', 'resources' => ['docs']])
        ->and($store->revocations)->toBe([
            ['grantId' => $latestGrant->id, 'actorIdentifier' => 'user', 'reason' => RevocationReasonEnum::Reconsent],
        ])
        ->and($store->replacedDecisions)->toBe([$decision]);
});

it('replaces only the grant for the consent organisation and preserves its sensitive scopes', function (): void {
    $store = new FakeGrantStore;
    $decisionFor = static fn (?string $organisation): ConsentDecisionData => new ConsentDecisionData(
        'client', 'user', 'https://app.example/callback', ['write'], null, [], false,
        organisationId: $organisation, sensitiveScopes: ['write'],
    );
    $original = $store->replace($decisionFor('selected-organisation'));
    $unscoped = $store->replace($decisionFor(null));
    $other = $store->replace($decisionFor('other-organisation'));
    $replacement = $store->replace($decisionFor('selected-organisation'));

    expect($replacement->metadata)->toBe(['organisation_id' => 'selected-organisation'])
        ->and($replacement->sensitiveScopes)->toBe(['write'])
        ->and($store->find($original->id)?->revocationReason)->toBe(RevocationReasonEnum::Reconsent)
        ->and($store->find($unscoped->id))->toBe($unscoped)
        ->and($store->find($other->id))->toBe($other);
});

it('lists dated revoked grants for the requested user newest first and strictly after the cutoff', function (): void {
    $store = new FakeGrantStore;
    $user = (new TestUser)->forceFill(['id' => 42]);
    $cutoff = new DateTimeImmutable('2026-01-01T00:00:00Z');
    $snapshot = static fn (string $id, bool $isRevoked, ?DateTimeImmutable $revokedAt, string $owner = '42'): GrantRecordData => new GrantRecordData(
        $id, 'client', $owner, $isRevoked, ['read'], null, null, revokedAt: $revokedAt,
    );
    $recent = $snapshot('recent', true, $cutoff->modify('+1 day'));
    $latest = $snapshot('latest', true, $cutoff->modify('+2 days'));

    foreach ([
        $recent,
        $snapshot('at-cutoff', true, $cutoff),
        $snapshot('without-date', true, null),
        $snapshot('another-user', true, $cutoff->modify('+1 day'), '43'),
        $snapshot('active', false, $cutoff->modify('+1 day')),
        $latest,
    ] as $grant) {
        $store->seed($grant);
    }

    expect($store->revokedForUserSince($user, $cutoff))->toBe([$latest, $recent]);
});

it('replaces the first matching active installation across all grant dimensions', function (): void {
    $store = new FakeGrantStore;
    $installation = new GrantInstallationData('installation', 'thumbprint', 'organisation');
    $replacementInstallation = new GrantInstallationData('installation', 'new-thumbprint', 'organisation');
    $otherOrganisation = new GrantInstallationData('installation', 'thumbprint', 'another-organisation');
    $otherInstallation = new GrantInstallationData('other-installation', 'thumbprint', 'organisation');
    $previous = fakeStoreGrant('previous', installation: $installation);
    $otherGrants = [
        fakeStoreGrant('legacy'),
        fakeStoreGrant('revoked', isRevoked: true, installation: $installation),
        fakeStoreGrant('other-client', clientId: 'different', installation: $installation),
        fakeStoreGrant('other-user', userIdentifier: 'different', installation: $installation),
        fakeStoreGrant('other-organisation', installation: $otherOrganisation),
        fakeStoreGrant('other-installation', installation: $otherInstallation),
    ];

    foreach ([...$otherGrants, $previous, fakeStoreGrant('duplicate', installation: $installation)] as $grant) {
        $store->seed($grant);
    }

    $decision = new ConsentDecisionData(
        'client', 'user', 'https://app.example/callback', ['read'], null, [], false,
        resourceScopes: ['https://app.example/companion' => 'companion:device'],
        installation: $replacementInstallation,
    );
    $replacement = $store->replaceForInstallation($decision);

    expect($replacement->previousGrant)->toBe($previous)
        ->and($replacement->grant->installation)->toBe($replacementInstallation)
        ->and($replacement->grant->resourceScopes)->toBe($decision->resourceScopes)
        ->and($store->find($previous->id)?->isRevoked)->toBeTrue();

    foreach ($otherGrants as $grant) {
        expect($store->find($grant->id))->toBe($grant);
    }
});

it('requires a decision with an installation for installation reconsent', function (): void {
    $decision = new ConsentDecisionData('client', 'user', 'https://app.example/callback', [], null, [], false);

    expect(fn () => (new FakeGrantStore)->replaceForInstallation($decision))
        ->toThrow(LogicException::class, 'The decision is missing an installation.');
});

it('retains grant evidence until its revocation is strictly older than the purge cutoff', function (): void {
    $this->freezeSecond();
    $revokedAt = now()->toDateTimeImmutable();
    $authorizedAt = $revokedAt->modify('-1 day');
    $installation = new GrantInstallationData('installation', 'thumbprint');
    $approvedScopes = ['https://app.example/mcp' => 'mcp:use'];
    $grant = new GrantRecordData(
        'selected', 'client', 'user', false, ['read'], $authorizedAt, $authorizedAt,
        display: ['role' => 'reader'], metadata: ['source' => 'fixture'],
        resourceScopes: $approvedScopes, installation: $installation,
    );
    $otherClientGrant = fakeStoreGrant('other-client', clientId: 'another-client');
    $otherRevokedGrant = fakeStoreGrant('other-revoked', isRevoked: true);
    $store = new FakeGrantStore;
    $store->seed($grant);
    $store->seed($otherClientGrant);
    $store->seed($otherRevokedGrant);

    $store->revokeAllForClient('client', 'administrator', RevocationReasonEnum::Security);
    $revoked = $store->find($grant->id);

    expect($store->revocations)->toBe([
        ['grantId' => $grant->id, 'actorIdentifier' => 'administrator', 'reason' => RevocationReasonEnum::Security],
    ])->and($revoked?->isRevoked)->toBeTrue()
        ->and($revoked?->scopes)->toBe($grant->scopes)
        ->and($revoked?->authorizedAt)->toBe($authorizedAt)
        ->and($revoked?->lastUsedAt)->toBe($authorizedAt)
        ->and($revoked?->revokedAt)->toEqual($revokedAt)
        ->and($revoked?->revocationReason)->toBe(RevocationReasonEnum::Security)
        ->and($revoked?->installation)->toBe($installation)
        ->and($revoked?->resourceScopes)->toBe($approvedScopes)
        ->and($revoked?->display)->toBe($grant->display)
        ->and($revoked?->metadata)->toBe($grant->metadata)
        ->and($store->find($otherClientGrant->id))->toBe($otherClientGrant)
        ->and($store->purgeRevokedBefore($revokedAt))->toBe(0)
        ->and($store->purgeRevokedBefore($revokedAt->modify('+1 second')))->toBe(1)
        ->and($store->find($grant->id))->toBeNull();
});

it('lists distinct historical clients and active grants for the selected user', function (): void {
    $store = new FakeGrantStore;
    $firstGrant = fakeStoreGrant('first', userIdentifier: '42');
    $secondGrant = fakeStoreGrant('second', userIdentifier: '42');
    $otherGrant = fakeStoreGrant('other', clientId: 'other-client', userIdentifier: 'another-user');
    $revokedGrant = fakeStoreGrant('revoked', clientId: 'revoked-client', userIdentifier: '42', isRevoked: true);

    foreach ([$firstGrant, $secondGrant, $otherGrant, $revokedGrant] as $grant) {
        $store->seed($grant);
    }

    $integerPrincipal = (new TestUser)->forceFill(['id' => 42]);
    $stringPrincipal = (new TestUser)->setKeyType('string')->forceFill(['id' => '42']);
    expect($store->everAuthorized(['client', 'revoked-client', 'unknown-client']))->toBe(['client', 'revoked-client'])
        ->and($store->activeForUser($integerPrincipal))->toBe([$firstGrant, $secondGrant])
        ->and($store->activeForUser($stringPrincipal))->toBe([$firstGrant, $secondGrant])
        ->and($store->activeForUser(new TestUser))->toBe([]);
});
