<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Support\Facades\Auth;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpGrantRevokedEvent;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\PendingRevocationsService;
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
        $connection = Passport::token()->getConnection();
        // Committed first: should a GrantStoreContract that commits on its own keep the grant revoked
        // while the rest rolls back, this row survives and the revoke is completed from it, once.
        $operationId = PendingRevocationsService::open($grant, $reason);
        $isGrantWriteStarted = false;

        try {
            // One transaction on Passport's connection, holding the client's lock shared with approval
            // and other revokes; of two revokes, the second finds the grant inactive and records nothing.
            // The grant is written first, before any binding, token, code or audit write: a product that
            // locks its grant rows and then deletes Passport rows (an account erasure) takes the shared
            // rows in the same order, so the two never deadlock. The operation row is deleted last, in
            // the same commit as the entry. The event follows the commit.
            $isRevoked = $connection->transaction(function () use ($grant, $user, $actorIdentifier, $reason, $operationId, &$isGrantWriteStarted): bool {
                PendingRevocationsService::lockClient($grant->clientId);

                if (! $this->hasActiveGrant($grant)) {
                    PendingRevocationsService::close($operationId);

                    return false;
                }

                $isGrantWriteStarted = true;
                $this->grantStore->revoke($grant->id, $actorIdentifier, $reason);
                $this->revokeCredentialsAndRecord($grant, $user, $reason, $operationId);
                PendingRevocationsService::close($operationId);

                return true;
            });
        } catch (Throwable $transactionFailure) {
            // Commit the Passport revocation on its own so the credentials cannot be used meanwhile.
            $connection->transaction(fn () => $this->revokeGrantTokens->revokePassportTokens($grant));

            // The grant is still active: nothing was revoked, and a retry starts over.
            if (! $isGrantWriteStarted || $this->hasActiveGrant($grant)) {
                // Never masks the failure; a row left behind is closed by mcp-oauth:complete-revocations.
                rescue(static fn () => PendingRevocationsService::close($operationId), report: false);

                throw $transactionFailure;
            }

            // A store on a connection of its own committed the revoke. Complete it now; should that
            // fail too, the operation row stays for mcp-oauth:complete-revocations.
            app(ExceptionHandler::class)->report($transactionFailure);
            $isRevoked = $this->completeWithin($connection, $operationId, $grant, $user, $reason);
        }

        if ($isRevoked) {
            $this->announce($grant, $actorIdentifier, $reason);
        }
    }

    /**
     * Completes an operation whose revoke failed after its grant was revoked: retires the binding,
     * revokes the tokens and codes, records the one entry and announces the revoke. An operation
     * whose grant is still active (it failed before the grant write) or gone (erased) is closed
     * without an entry. Run by mcp-oauth:complete-revocations; idempotent.
     *
     * @return bool whether this call completed it
     */
    public function complete(string $operationId, string $grantId, RevocationReasonEnum $reason): bool
    {
        $grant = $this->grantStore->find($grantId);

        if ($grant === null || ! $grant->isRevoked) {
            Passport::token()->getConnection()->transaction(function () use ($operationId, $grant): void {
                if ($grant !== null) {
                    PendingRevocationsService::lockClient($grant->clientId);
                }

                // Re-read under the lock: a revoke may have revoked it meanwhile and completed itself.
                if ($grant === null || $this->hasActiveGrant($grant)) {
                    PendingRevocationsService::close($operationId);
                }
            });

            return false;
        }

        // Connected apps revokes the user's own grant, so for that reason the actor is its user.
        $user = $reason === RevocationReasonEnum::User ? $this->userOf($grant) : null;

        if (! $this->completeWithin(Passport::token()->getConnection(), $operationId, $grant, $user, $reason)) {
            return false;
        }

        $this->announce($grant, $reason === RevocationReasonEnum::User ? $grant->userIdentifier : null, $reason);

        return true;
    }

    private function completeWithin(ConnectionInterface $connection, string $operationId, GrantRecordData $grant, ?Authenticatable $user, RevocationReasonEnum $reason): bool
    {
        return $connection->transaction(function () use ($operationId, $grant, $user, $reason): bool {
            PendingRevocationsService::lockClient($grant->clientId);

            // Another completion of the same operation went first.
            if (! PendingRevocationsService::isOpen($operationId)) {
                return false;
            }

            $this->revokeCredentialsAndRecord($grant, $user, $reason, $operationId);
            PendingRevocationsService::close($operationId);

            return true;
        });
    }

    private function announce(GrantRecordData $grant, ?string $actorIdentifier, RevocationReasonEnum $reason): void
    {
        event(new McpGrantRevokedEvent($grant->id, $grant->clientId, $grant->userIdentifier, $actorIdentifier, $reason, $grant->installation?->installId));
    }

    /** The audit causer of a completion in a later request: the grant's user, from Passport's user provider. */
    private function userOf(GrantRecordData $grant): ?Authenticatable
    {
        $guard = config('passport.guard');
        $provider = is_string($guard) ? config("auth.guards.{$guard}.provider") : null;

        return is_string($provider) ? Auth::createUserProvider($provider)?->retrieveById($grant->userIdentifier) : null;
    }

    private function hasActiveGrant(GrantRecordData $grant): bool
    {
        return $this->grantStore->find($grant->id)?->isRevoked === false;
    }

    /**
     * The grant's tokens and unexchanged codes, and its audit entry: every
     * write of the revoke except the grant's own.
     */
    private function revokeCredentialsAndRecord(GrantRecordData $grant, ?Authenticatable $user, RevocationReasonEnum $reason, string $operationId): void
    {
        $this->revokeGrantTokens->execute($grant, $reason);

        $this->auditLogger->record('oauth_grant_revoked', $user, $grant->id, [
            'client_id' => $grant->clientId,
            'redirect_host' => OAuthConsentRecord::redirectHostOfGrant($grant->id),
            'reason' => $reason->value,
            'operation_id' => $operationId,
            ...($grant->installation === null ? [] : ['install_id' => $grant->installation->installId]),
        ]);
    }
}
