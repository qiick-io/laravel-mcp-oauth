<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpGrantRevokedEvent;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\GrantBindingsService;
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
        // lock shared with approval and other revokes. Of two revokes, the
        // second finds it no longer active and changes and records nothing.
        // The grant is written first, before any binding, token, code or audit
        // write: a product that locks its grant rows and then deletes Passport
        // rows (an account erasure) takes the shared rows in the same order, so
        // the two never deadlock. A GrantStoreContract that commits on its own
        // keeps the grant revoked if a later write fails; the catch below then
        // revokes the tokens and retries the bookkeeping once. The event follows
        // the commit, so listeners never hear of a revoke that rolled back.
        $isGrantWriteStarted = false;

        $connection = Passport::token()->getConnection();

        try {
            $isRevoked = $connection->transaction(function () use ($grant, $user, $actorIdentifier, $reason, &$isGrantWriteStarted): bool {
                GrantBindingsService::lockClientForRevocation($grant->clientId);

                if (! $this->hasActiveGrant($grant)) {
                    return false;
                }

                $isGrantWriteStarted = true;
                $this->grantStore->revoke($grant->id, $actorIdentifier, $reason);
                $this->revokeCredentialsAndRecord($grant, $user, $reason);

                return true;
            });
        } catch (Throwable $transactionFailure) {
            // A failed binding, audit or grant write rolls back the first
            // transaction. Commit the Passport revocation independently so
            // the credentials cannot be used while bookkeeping is retried.
            $connection->transaction(fn () => $this->revokeGrantTokens->revokePassportTokens($grant));

            // A GrantStoreContract on a connection of its own committed the revoke,
            // then Passport's transaction failed (its commit): finish the
            // remaining bookkeeping and record its one audit entry.
            if (! $isGrantWriteStarted || $this->hasActiveGrant($grant)) {
                throw $transactionFailure;
            }

            app(ExceptionHandler::class)->report($transactionFailure);
            $connection->transaction(function () use ($grant, $user, $reason): void {
                GrantBindingsService::lockClientForRevocation($grant->clientId);
                $this->revokeCredentialsAndRecord($grant, $user, $reason);
            });
            $isRevoked = true;
        }

        if ($isRevoked) {
            event(new McpGrantRevokedEvent($grant->id, $grant->clientId, $grant->userIdentifier, $actorIdentifier, $reason, $grant->installation?->installId));
        }
    }

    private function hasActiveGrant(GrantRecordData $grant): bool
    {
        return $this->grantStore->find($grant->id)?->isRevoked === false;
    }

    /**
     * The grant's tokens and unexchanged codes, and its audit entry: every
     * write of the revoke except the grant's own.
     */
    private function revokeCredentialsAndRecord(GrantRecordData $grant, ?Authenticatable $user, RevocationReasonEnum $reason): void
    {
        $this->revokeGrantTokens->execute($grant, $reason);

        $this->auditLogger->record('oauth_grant_revoked', $user, $grant->id, [
            'client_id' => $grant->clientId,
            'redirect_host' => OAuthConsentRecord::redirectHostOfGrant($grant->id),
            'reason' => $reason->value,
            ...($grant->installation === null ? [] : ['install_id' => $grant->installation->installId]),
        ]);
    }
}
