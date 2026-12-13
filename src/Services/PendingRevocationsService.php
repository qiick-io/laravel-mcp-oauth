<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use DateTimeInterface;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Models\OAuthClientMetadata;

/**
 * Connected apps revocations in flight (`oauth_pending_revocations`, on Passport's connection).
 *
 * A row is committed before the product grant is written and deleted in the commit that records
 * the revoke. A GrantStoreContract that commits on its own can keep a grant revoked while the
 * rest of the revoke rolls back; the row then survives and mcp-oauth:complete-revocations
 * finishes the bookkeeping and records the one audit entry. Erasure deletes a person's rows,
 * after their Passport rows, as a revoke does.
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

    /**
     * Commits the pending row and the client's lock row, outside any transaction of the revoke.
     *
     * @return string the operation id
     */
    public static function open(GrantRecordData $grant, RevocationReasonEnum $reason): string
    {
        $operationId = (string) Str::uuid7();
        $createdAt = Date::now('UTC');
        self::query()->insertOrIgnore(['id' => $grant->clientId, 'client_id' => $grant->clientId, 'created_at' => $createdAt]);
        self::query()->insert([
            'id' => $operationId,
            'client_id' => $grant->clientId,
            'grant_id' => $grant->id,
            'user_identifier' => $grant->userIdentifier,
            'reason' => $reason->value,
            'created_at' => $createdAt,
        ]);

        return $operationId;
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

    /** Called under lockClient(): a plain read, so it takes no lock before the grant's. */
    public static function isOpen(string $operationId): bool
    {
        return self::query()->where('id', $operationId)->whereNotNull('grant_id')->exists();
    }

    public static function close(string $operationId): void
    {
        self::query()->where('id', $operationId)->whereNotNull('grant_id')->delete();
    }

    /**
     * Operations opened before the cutoff and never closed: their revoke failed or is still running.
     *
     * @return list<object{id: string, grant_id: string, reason: string}>
     */
    public static function openedBefore(DateTimeInterface $cutoff): array
    {
        /** @var list<object{id: string, grant_id: string, reason: string}> $operations */
        $operations = self::query()->whereNotNull('grant_id')->where('created_at', '<', $cutoff)
            ->orderBy('created_at')->get(['id', 'grant_id', 'reason'])->all();

        return $operations;
    }

    public static function query(): Builder
    {
        return Passport::token()->getConnection()->table(self::TABLE)->useWritePdo();
    }
}
