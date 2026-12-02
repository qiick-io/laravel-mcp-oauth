<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Database\SQLiteConnection;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpGrantRevokedEvent;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Throwable;

/**
 * Revokes a Connected apps grant at the user's request or the first use
 * of an expired installation. Its tokens and unexchanged authorization
 * codes are revoked so a credential already in flight cannot be used.
 *
 * Code bindings identify the exact grant, so another tenant's codes and
 * credentials survive a revocation for the same client and user.
 *
 * Dispatches {@see McpGrantRevokedEvent}.
 *
 * @internal
 */
final class RevokeConnectedAppAction
{
    public function __construct(
        private readonly GrantStoreContract $grantStore,
        private readonly RevokeGrantTokensAction $revokeGrantTokens,
        private readonly AuditLoggerContract $auditLogger,
    ) {}

    public function execute(GrantRecordData $grant, Authenticatable $user): void
    {
        $this->revoke($grant, $user, RevocationReasonEnum::User);
    }

    /** The caller has checked the absolute lifetime of this installation. */
    public function expire(GrantRecordData $grant): void
    {
        $this->revoke($grant, null, RevocationReasonEnum::Expired);
    }

    private function revoke(GrantRecordData $grant, ?Authenticatable $user, RevocationReasonEnum $reason): void
    {
        $actorIdentifier = $user === null ? null : PassportUserIdentifier::of($user);

        // One transaction on Passport's connection, holding the client's row
        // lock so two revokes of one grant run one after the other: the
        // second finds it no longer active and changes and records nothing.
        // The grant is written last, after the tokens, codes and audit entry
        // (AuditLoggerContract): a failure before it leaves the grant active, even in
        // a GrantStoreContract that commits on its own, and the revoke can be retried.
        // The event follows the commit, so listeners never hear of a revoke
        // that rolled back.
        $isGrantWriteStarted = false;

        try {
            $isRevoked = Passport::token()->getConnection()->transaction(function () use ($grant, $user, $actorIdentifier, $reason, &$isGrantWriteStarted): bool {
                $metadata = OAuthClientMetadata::query()->where('client_id', $grant->clientId);

                if ($grant->installation !== null && $metadata->getConnection() instanceof SQLiteConnection) {
                    // SQLite needs a write lock before checking whether this installation is active.
                    $metadata->where('has_per_install_grants', true)->toBase()->update(['has_per_install_grants' => true]);
                }

                Passport::client()->newQuery()->whereKey($grant->clientId)->lockForUpdate()->first();

                if (! $this->hasActiveGrant($grant)) {
                    return false;
                }

                $this->revokeCredentialsAndRecord($grant, $user, $reason);
                $isGrantWriteStarted = true;
                $this->grantStore->revoke($grant->id, $actorIdentifier, $reason);

                return true;
            });
        } catch (Throwable $transactionFailure) {
            // A GrantStoreContract on a connection of its own committed the revoke,
            // then Passport's transaction failed (its commit): the grant cannot
            // be un-revoked, so its credentials and its one entry are written
            // again and the revoke completes. Anything else is rethrown untouched.
            if (! $isGrantWriteStarted || $this->hasActiveGrant($grant)) {
                throw $transactionFailure;
            }

            app(ExceptionHandler::class)->report($transactionFailure);
            Passport::token()->getConnection()->transaction(fn () => $this->revokeCredentialsAndRecord($grant, $user, $reason));
            $isRevoked = true;
        }

        if ($isRevoked) {
            event(new McpGrantRevokedEvent($grant->id, $grant->clientId, $grant->userIdentifier, $actorIdentifier, $reason, $grant->installation?->installId));
        }
    }

    private function hasActiveGrant(GrantRecordData $grant): bool
    {
        return $this->grantStore->find($grant->id)?->revoked === false;
    }

    /**
     * The grant's tokens and unexchanged codes, and its audit entry: every
     * write of the revoke except the grant's own.
     */
    private function revokeCredentialsAndRecord(GrantRecordData $grant, ?Authenticatable $user, RevocationReasonEnum $reason): void
    {
        $this->revokeGrantTokens->execute($grant);

        $this->auditLogger->record('oauth_grant_revoked', $user, $grant->id, [
            'client_id' => $grant->clientId,
            'redirect_host' => OAuthConsentRecord::redirectHostOfGrant($grant->id),
            'reason' => $reason->value,
            ...($grant->installation === null ? [] : ['install_id' => $grant->installation->installId]),
        ]);
    }
}
