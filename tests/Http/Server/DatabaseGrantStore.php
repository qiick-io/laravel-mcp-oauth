<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Tests\Http\Server;

use DateTimeImmutable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use LogicException;
use Qiick\McpOAuth\Contracts\InstallationGrantStoreContract;
use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Data\GrantInstallationData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Data\GrantReplacementData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;

/**
 * A product's grant table, as small as the contract allows. The `php -S`
 * workers share nothing but the database, so the in-memory FakeGrantStore
 * cannot serve the `http` group.
 */
final class DatabaseGrantStore implements InstallationGrantStoreContract
{
    public const string TABLE = 'http_flow_grants';

    public function find(string $grantId): ?GrantRecordData
    {
        $row = DB::table(self::TABLE)->where('id', $grantId)->first();

        return $row === null ? null : self::recordFrom($row);
    }

    public function activeFor(string $clientId, string $userIdentifier): ?GrantRecordData
    {
        $row = DB::table(self::TABLE)
            ->where('client_id', $clientId)
            ->where('user_identifier', $userIdentifier)
            ->where('revoked', false)
            ->orderByDesc('authorized_at')
            ->first();

        return $row === null ? null : self::recordFrom($row);
    }

    public function replace(ConsentDecisionData $decision): GrantRecordData
    {
        return DB::transaction(function () use ($decision): GrantRecordData {
            DB::table(self::TABLE)
                ->where('client_id', $decision->clientId)
                ->where('user_identifier', $decision->userIdentifier)
                ->where('organisation_id', $decision->organisationId)
                ->where('revoked', false)
                ->lockForUpdate()
                ->update(['revoked' => true, 'revocation_reason' => RevocationReasonEnum::Reconsent->value, 'revoked_at' => now()]);

            return $this->insertDecision($decision);
        });
    }

    public function replaceForInstallation(ConsentDecisionData $decision): GrantReplacementData
    {
        $installation = $decision->installation ?? throw new LogicException('The decision requires an installation.');

        return DB::transaction(function () use ($decision, $installation): GrantReplacementData {
            // Approval already holds the client's metadata lock, including when no grant exists yet.
            $previousRow = DB::table(self::TABLE)
                ->where('client_id', $decision->clientId)
                ->where('user_identifier', $decision->userIdentifier)
                ->where('organisation_id', $installation->organisationId)
                ->where('install_id', $installation->installId)
                ->where('revoked', false)
                ->lockForUpdate()
                ->first();
            $previousGrant = $previousRow === null ? null : self::recordFrom($previousRow);

            if ($previousGrant !== null) {
                $this->revoke($previousGrant->id, $decision->userIdentifier, RevocationReasonEnum::Reconsent);
            }

            return new GrantReplacementData($this->insertDecision($decision), $previousGrant);
        });
    }

    private function insertDecision(ConsentDecisionData $decision): GrantRecordData
    {
        $grantId = (string) Str::uuid7();
        DB::table(self::TABLE)->insert([
            'id' => $grantId,
            'client_id' => $decision->clientId,
            'user_identifier' => $decision->userIdentifier,
            'revoked' => false,
            'scopes' => json_encode($decision->scopes, JSON_THROW_ON_ERROR),
            'resource_scopes' => json_encode($decision->resourceScopes, JSON_THROW_ON_ERROR),
            'authorized_at' => now(),
            'organisation_id' => $decision->organisationId,
            'install_id' => $decision->installation?->installId,
            'companion_jkt' => $decision->installation?->keyThumbprint,
        ]);

        return $this->find($grantId) ?? throw new LogicException('The grant just written is missing.');
    }

    public function revoke(string $grantId, ?string $actorIdentifier, RevocationReasonEnum $reason): void
    {
        DB::table(self::TABLE)
            ->where('id', $grantId)
            ->where('revoked', false)
            ->update(['revoked' => true, 'revocation_reason' => $reason->value, 'revoked_at' => now()]);
    }

    public function revokeAllForClient(string $clientId, ?string $actorIdentifier, RevocationReasonEnum $reason): void
    {
        DB::table(self::TABLE)
            ->where('client_id', $clientId)
            ->where('revoked', false)
            ->update(['revoked' => true, 'revocation_reason' => $reason->value, 'revoked_at' => now()]);
    }

    public function everAuthorized(array $clientIds): array
    {
        /** @var list<string> $authorizedClientIds */
        $authorizedClientIds = DB::table(self::TABLE)->whereIn('client_id', $clientIds)->distinct()->pluck('client_id')->all();

        return $authorizedClientIds;
    }

    public function activeForUser(Authenticatable $user): array
    {
        /** @var int|string $authIdentifier */
        $authIdentifier = $user->getAuthIdentifier();

        return DB::table(self::TABLE)
            ->where('user_identifier', (string) $authIdentifier)
            ->where('revoked', false)
            ->get()
            ->map(static fn (object $row): GrantRecordData => self::recordFrom($row))
            ->values()
            ->all();
    }

    public function purgeRevokedBefore(DateTimeImmutable $cutoff): int
    {
        return DB::table(self::TABLE)->where('revoked', true)->where('revoked_at', '<', $cutoff)->delete();
    }

    public function bindingKey(GrantRecordData $grant): string
    {
        return $grant->id;
    }

    private static function recordFrom(object $row): GrantRecordData
    {
        /** @var object{id: string, client_id: string, user_identifier: string, revoked: bool|int|string, scopes: string, resource_scopes: string, authorized_at: string, organisation_id: ?string, install_id: ?string, companion_jkt: string, revocation_reason: ?string} $row */
        /** @var list<string> $scopes */
        $scopes = json_decode($row->scopes, true);
        /** @var array<string, string> $resourceScopes */
        $resourceScopes = json_decode($row->resource_scopes, true, flags: JSON_THROW_ON_ERROR);
        // A product's JSON storage may return the same pairs in a different order.
        ksort($resourceScopes);

        return new GrantRecordData(
            id: $row->id,
            clientId: $row->client_id,
            userIdentifier: $row->user_identifier,
            revoked: (bool) $row->revoked,
            scopes: $scopes,
            authorizedAt: new DateTimeImmutable($row->authorized_at),
            lastUsedAt: null,
            revocationReason: $row->revocation_reason === null ? null : RevocationReasonEnum::from($row->revocation_reason),
            resourceScopes: $resourceScopes,
            installation: $row->install_id === null ? null : new GrantInstallationData($row->install_id, $row->companion_jkt, $row->organisation_id),
        );
    }
}
