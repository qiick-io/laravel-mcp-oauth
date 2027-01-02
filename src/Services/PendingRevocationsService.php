<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Closure;
use DateTimeImmutable;
use DateTimeZone;
use Generator;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Data\PendingRevocationData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Internal\KeysetPages;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use SensitiveParameter;

/**
 * Connected apps revocations in flight (`oauth_pending_revocations`, on Passport's connection).
 *
 * A revoke claims its grant's operation under the client's lock, and only while the grant is
 * active: from then on, no other Connected apps revoke can write that grant (one operation per
 * grant, unique), and the claimed revocation paths use exclusive reasons. So once the
 * grant reads revoked with the operation's reason, this operation revoked it, even when a
 * GrantStoreContract committed that on its own while the rest rolled back. The operation is
 * deleted in the commit that records the revoke. A claim is leased: mcp-oauth:complete-revocations
 * claims only operations whose lease ran out, so it never acts on a revoke still running.
 * Erasure deletes a person's rows, after their Passport rows, as a revoke does.
 *
 * A row without a grant or user is the client's revocation lock, for a client without a metadata row.
 * Account erasure locks the product grant and then reads `oauth_clients` (shared locks on
 * InnoDB) to delete the person's Passport rows, so a revoke must not lock the client row
 * before it writes the grant; it locks this row instead, which no eraser reads.
 *
 * @internal
 */
final class PendingRevocationsService
{
    public const string TABLE = 'oauth_pending_revocations';

    /** Long enough for a revoke to finish: until then, no completion acts on its operation. */
    public static function leaseSeconds(): int
    {
        return 300;
    }

    /** Commits the client's lock row, outside any transaction, so lockClient() always finds one. */
    public static function ensureClientLock(string $clientId): void
    {
        self::query()->insertOrIgnore(['id' => $clientId, 'client_id' => $clientId, 'created_at' => Date::now('UTC')]);
    }

    /**
     * Serializes with approval and the client's other Connected apps revokes and completions, before
     * any grant read: the metadata row when there is one, else the client's lock row.
     */
    public static function lockClient(string $clientId): void
    {
        if (OAuthClientMetadata::lockForGrantWrite($clientId) === null) {
            self::query()->where('id', $clientId)->whereNull('grant_id')->lockForUpdate()->first();
        }
    }

    /**
     * Under lockClient(): claims the grant's operation. A new one only while the grant is active;
     * an existing one only once its lease ran out, keeping its reason and age.
     *
     * @param  Closure(): bool  $isGrantActive
     * @return PendingRevocationData|null null while another claim holds the operation, or when there
     *                                    is nothing to revoke
     */
    public static function claim(GrantRecordData $grant, RevocationReasonEnum $reason, Closure $isGrantActive): ?PendingRevocationData
    {
        /** @var object{id: string}|null $existing */
        $existing = self::query()->where('grant_id', $grant->id)->first(['id']);

        if ($existing !== null) {
            return self::takeOver($existing->id, $grant->clientId, $grant->id);
        }

        if (! $isGrantActive()) {
            return null;
        }

        $now = Date::now('UTC');
        $operation = new PendingRevocationData((string) Str::uuid7(), $grant->clientId, $grant->id, $reason);
        self::query()->insert([
            'id' => $operation->id(),
            'client_id' => $grant->clientId,
            'grant_id' => $grant->id,
            'user_identifier' => $grant->userIdentifier,
            'reason' => $reason->value,
            'leased_until' => $now->copy()->addSeconds(self::leaseSeconds()),
            'created_at' => $now,
        ]);

        return $operation;
    }

    /** Under lockClient(): a new claim on the operation, if its lease ran out. */
    public static function takeOver(#[SensitiveParameter] string $operationId, string $clientId, string $grantId): ?PendingRevocationData
    {
        /** @var object{reason: string}|null $expired */
        $expired = self::query()->where('id', $operationId)->whereNotNull('grant_id')
            ->where('leased_until', '<=', Date::now('UTC'))->first(['reason']);

        if ($expired === null) {
            return null;
        }

        $claimId = (string) Str::uuid7();
        self::query()->where('id', $operationId)->update(['id' => $claimId, 'leased_until' => Date::now('UTC')->addSeconds(self::leaseSeconds())]);

        return new PendingRevocationData($claimId, $clientId, $grantId, RevocationReasonEnum::from($expired->reason), isNew: false);
    }

    /** Under lockClient(): a plain read, so it takes no lock before the grant's. */
    public static function isClaimed(#[SensitiveParameter] string $claimId): bool
    {
        return self::query()->where('id', $claimId)->whereNotNull('grant_id')->exists();
    }

    /** Under lockClient(): keep the reason of the request that owns the claim. */
    public static function reasonForGrant(string $grantId): ?RevocationReasonEnum
    {
        /** @var string|null $reason */
        $reason = self::query()->where('grant_id', $grantId)->value('reason');

        return $reason === null ? null : RevocationReasonEnum::from($reason);
    }

    /** @return bool whether the claim was still there to delete */
    public static function close(#[SensitiveParameter] string $claimId): bool
    {
        return self::query()->where('id', $claimId)->whereNotNull('grant_id')->delete() === 1;
    }

    /**
     * Operations whose lease ran out when the read began: their revoke failed or stopped. Oldest
     * first, read a page at a time by (created_at, id), as the caller iterates: a worker outage
     * can leave thousands. A completed operation leaves the set (deleted, or leased again under a
     * new id), and one that failed again stays behind the cursor, so every operation comes once.
     *
     * @return Generator<int, object{id: string, client_id: string, grant_id: string, created_at: string}>
     */
    public static function expired(): Generator
    {
        $now = Date::now('UTC');
        $rowsPerPage = KeysetPages::current()->rowsPerPage;
        $last = null;

        do {
            $operations = self::query()->whereNotNull('grant_id')->where('leased_until', '<=', $now);

            if ($last !== null) {
                $operations->where(static fn (Builder $after) => $after->where('created_at', '>', $last->created_at)
                    ->orWhere(static fn (Builder $sameInstant) => $sameInstant->where('created_at', $last->created_at)->where('id', '>', $last->id)));
            }

            /** @var list<object{id: string, client_id: string, grant_id: string, created_at: string}> $page */
            $page = $operations->orderBy('created_at')->orderBy('id')->limit($rowsPerPage)
                ->get(['id', 'client_id', 'grant_id', 'created_at'])->all();

            foreach ($page as $operation) {
                yield $operation;
            }

            $last = $page === [] ? null : $page[array_key_last($page)];
        } while (count($page) === $rowsPerPage);
    }

    /** When the oldest unfinished operation was opened: retention keeps every grant revoked since. */
    public static function oldestOpenedAt(): ?DateTimeImmutable
    {
        $oldest = self::query()->whereNotNull('grant_id')->min('created_at');

        return is_string($oldest) ? new DateTimeImmutable($oldest, new DateTimeZone('UTC')) : null;
    }

    public static function query(): Builder
    {
        return Passport::token()->getConnection()->table(self::TABLE)->useWritePdo();
    }
}
