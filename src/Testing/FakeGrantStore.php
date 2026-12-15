<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Testing;

use Closure;
use DateTimeImmutable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use LogicException;
use Qiick\McpOAuth\Contracts\AccountGrantStoreContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Contracts\InstallationGrantStoreContract;
use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Data\GrantReplacementData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;

/**
 * In-memory {@see GrantStoreContract} for package tests and product fakes.
 *
 * @api
 */
final class FakeGrantStore implements AccountGrantStoreContract, InstallationGrantStoreContract
{
    /** @var array<string, GrantRecordData> */
    private array $grantsById = [];

    /** @var list<array{grantId: string, actorIdentifier: ?string, reason: RevocationReasonEnum}> */
    public array $revocations = [];

    /** @var array<string, DateTimeImmutable> when each grant was revoked */
    private array $revokedAtById = [];

    /** @param (Closure(GrantRecordData): void)|null $onSeed */
    public function __construct(private readonly ?Closure $onSeed = null) {}

    public function seed(GrantRecordData $grant): void
    {
        $this->onSeed?->__invoke($grant);
        $this->grantsById[$grant->id] = $grant;
    }

    public function find(string $grantId): ?GrantRecordData
    {
        return $this->grantsById[$grantId] ?? null;
    }

    public function activeFor(string $clientId, string $userIdentifier): ?GrantRecordData
    {
        $matchingGrants = array_filter(
            $this->grantsById,
            static fn (GrantRecordData $grant): bool => ! $grant->isRevoked
                && $grant->clientId === $clientId
                && $grant->userIdentifier === $userIdentifier,
        );

        return $matchingGrants === [] ? null : $matchingGrants[array_key_last($matchingGrants)];
    }

    /** @var list<ConsentDecisionData> decisions passed to replace(), oldest first */
    public array $replacedDecisions = [];

    /**
     * Revokes the active grant for (client, user) with RevocationReasonEnum::Reconsent,
     * then stores a new active grant built from the decision.
     */
    public function replace(ConsentDecisionData $decision): GrantRecordData
    {
        $earlierGrant = null;

        foreach ($this->grantsById as $grant) {
            if (! $grant->isRevoked && $grant->clientId === $decision->clientId && $grant->userIdentifier === $decision->userIdentifier
                && ($grant->metadata['organisation_id'] ?? null) === $decision->organisationId) {
                $earlierGrant = $grant;
            }
        }

        return $this->storeReplacement($decision, $earlierGrant);
    }

    public function replaceForInstallation(ConsentDecisionData $decision): GrantReplacementData
    {
        $installation = $decision->installation ?? throw new LogicException('The decision is missing an installation.');
        $priorGrant = null;

        foreach ($this->grantsById as $grant) {
            if (! $grant->isRevoked && $grant->clientId === $decision->clientId && $grant->userIdentifier === $decision->userIdentifier
                && $grant->installation?->installId === $installation->installId
                && $grant->installation->organisationId === $installation->organisationId) {
                $priorGrant = $grant;

                break;
            }
        }

        return new GrantReplacementData($this->storeReplacement($decision, $priorGrant), $priorGrant);
    }

    private function storeReplacement(ConsentDecisionData $decision, ?GrantRecordData $earlierGrant): GrantRecordData
    {
        $this->replacedDecisions[] = $decision;

        if ($earlierGrant !== null) {
            $this->revoke($earlierGrant->id, $decision->userIdentifier, RevocationReasonEnum::Reconsent);
        }

        $grant = new GrantRecordData(
            id: (string) Str::uuid7(),
            clientId: $decision->clientId,
            userIdentifier: $decision->userIdentifier,
            isRevoked: false,
            scopes: $decision->scopes,
            authorizedAt: Date::now('UTC')->toDateTimeImmutable(),
            lastUsedAt: null,
            display: ['role' => $decision->role, 'resources' => $decision->resources],
            metadata: $decision->organisationId === null ? [] : ['organisation_id' => $decision->organisationId],
            resourceScopes: $decision->resourceScopes,
            installation: $decision->installation,
            sensitiveScopes: $decision->sensitiveScopes,
        );
        $this->grantsById[$grant->id] = $grant;

        return $grant;
    }

    public function revoke(string $grantId, ?string $actorIdentifier, RevocationReasonEnum $reason): bool
    {
        $this->revocations[] = [
            'grantId' => $grantId,
            'actorIdentifier' => $actorIdentifier,
            'reason' => $reason,
        ];

        $existingGrant = $this->grantsById[$grantId] ?? null;

        if ($existingGrant === null || $existingGrant->isRevoked) {
            return false;
        }

        $revokedAt = Date::now('UTC')->toDateTimeImmutable();
        $this->revokedAtById[$grantId] = $revokedAt;

        $this->grantsById[$grantId] = new GrantRecordData(
            id: $existingGrant->id,
            clientId: $existingGrant->clientId,
            userIdentifier: $existingGrant->userIdentifier,
            isRevoked: true,
            scopes: $existingGrant->scopes,
            authorizedAt: $existingGrant->authorizedAt,
            lastUsedAt: $existingGrant->lastUsedAt,
            display: $existingGrant->display,
            revokedAt: $revokedAt,
            revocationReason: $reason,
            metadata: $existingGrant->metadata,
            resourceScopes: $existingGrant->resourceScopes,
            installation: $existingGrant->installation,
            sensitiveScopes: $existingGrant->sensitiveScopes,
        );

        return true;
    }

    public function purgeRevokedBefore(DateTimeImmutable $cutoff): int
    {
        $purgedCount = 0;

        foreach ($this->revokedAtById as $grantId => $revokedAt) {
            if ($revokedAt < $cutoff) {
                unset($this->grantsById[$grantId], $this->revokedAtById[$grantId]);
                $purgedCount++;
            }
        }

        return $purgedCount;
    }

    public function revokeAllForClient(string $clientId, ?string $actorIdentifier, RevocationReasonEnum $reason): void
    {
        foreach ($this->grantsById as $grant) {
            if ($grant->clientId === $clientId && ! $grant->isRevoked) {
                $this->revoke($grant->id, $actorIdentifier, $reason);
            }
        }
    }

    public function everAuthorized(array $clientIds): array
    {
        $authorizedClientIds = [];

        foreach ($this->grantsById as $grant) {
            if (in_array($grant->clientId, $clientIds, true)) {
                $authorizedClientIds[] = $grant->clientId;
            }
        }

        return array_values(array_unique($authorizedClientIds));
    }

    public function activeForUser(Authenticatable $user): array
    {
        $authIdentifier = $user->getAuthIdentifier();
        $userIdentifier = is_string($authIdentifier)
            ? $authIdentifier
            : (is_int($authIdentifier) ? (string) $authIdentifier : '');

        return array_values(array_filter(
            $this->grantsById,
            static fn (GrantRecordData $grant): bool => ! $grant->isRevoked
                && $grant->userIdentifier === $userIdentifier,
        ));
    }

    public function bindingKey(GrantRecordData $grant): string
    {
        return $grant->id;
    }

    public function activeAcrossOrganisationsForUser(Authenticatable $user): array
    {
        return $this->activeForUser($user);
    }

    /** @return list<GrantRecordData> */
    public function revokedForUserSince(Authenticatable $user, DateTimeImmutable $cutoff): array
    {
        $userIdentifier = PassportUserIdentifier::of($user);
        $grants = array_values(array_filter($this->grantsById, static fn (GrantRecordData $grant): bool => $grant->isRevoked
            && $grant->userIdentifier === $userIdentifier && $grant->revokedAt !== null && $grant->revokedAt > $cutoff));
        usort($grants, static fn (GrantRecordData $left, GrantRecordData $right): int => $right->revokedAt <=> $left->revokedAt);

        return $grants;
    }
}
