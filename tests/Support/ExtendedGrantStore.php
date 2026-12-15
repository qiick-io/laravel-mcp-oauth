<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Tests\Support;

use DateTimeImmutable;
use Illuminate\Contracts\Auth\Authenticatable;
use Qiick\McpOAuth\Contracts\AccountGrantStoreContract;
use Qiick\McpOAuth\Contracts\RevokedGrantHistoryContract;
use Qiick\McpOAuth\Data\GrantRecordData;

/** A product fake that explicitly opts in to the account revocation and grant history contracts. */
final class ExtendedGrantStore extends HookedGrantStore implements AccountGrantStoreContract, RevokedGrantHistoryContract
{
    /** @var list<GrantRecordData>|null */
    public ?array $history = null;

    /** @var list<GrantRecordData>|null */
    public ?array $connectedApps = null;

    public function activeForUser(Authenticatable $user): array
    {
        return $this->connectedApps ?? parent::activeForUser($user);
    }

    public function activeAcrossOrganisationsForUser(Authenticatable $user): array
    {
        return $this->grantStore->activeAcrossOrganisationsForUser($user);
    }

    public function revokedForUserSince(Authenticatable $user, DateTimeImmutable $cutoff): array
    {
        return $this->history ?? $this->grantStore->revokedForUserSince($user, $cutoff);
    }
}
