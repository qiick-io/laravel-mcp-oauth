<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Closure;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Support\Facades\Auth;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Data\PendingRevocationData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpGrantRevokedEvent;
use Qiick\McpOAuth\Exceptions\OAuthDiagnosticException;
use Qiick\McpOAuth\Exceptions\RevocationClaimLostException;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\PendingRevocationsService;
use Ramsey\Uuid\Uuid;
use SensitiveParameter;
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
 * @api
 */
final class RevokeConnectedAppAction
{
    public function __construct(
        private readonly GrantStoreContract $grantStore,
        private readonly RevokeGrantTokensAction $revokeGrantTokens,
        private readonly AuditLoggerContract $auditLogger,
    ) {}

    /**
     * Find the grant with ConnectedAppsService::activeGrantOf(), which only returns the user's own.
     *
     * @return bool whether the grant is revoked or gone. On false its credentials are disabled and another request holds the revocation.
     *
     * @throws AuthorizationException if the grant is not the user's own
     */
    public function execute(GrantRecordData $grant, Authenticatable $user): bool
    {
        if ($grant->userIdentifier !== PassportUserIdentifier::of($user)) {
            throw new AuthorizationException;
        }

        return $this->revoke($grant, $user, RevocationReasonEnum::User);
    }

    /**
     * The caller has checked the absolute lifetime of this installation.
     *
     * @internal
     */
    public function expire(GrantRecordData $grant): void
    {
        $this->revoke($grant, null, RevocationReasonEnum::Expired);
    }

    /**
     * The product has invalidated the associated browser sessions or authentication state.
     * For attribution, pass the initiating user resolved by Passport's user provider,
     * or null for unattended changes.
     *
     * @return bool as {@see execute()}
     */
    public function revokeAfterAccountSecurityChange(GrantRecordData $grant, RevocationReasonEnum $reason, ?Authenticatable $actor = null): bool
    {
        return $this->revoke($grant, $actor, $reason);
    }

    /**
     * The caller has required step-up. Recheck live authority before accepting the revocation.
     *
     * @internal
     *
     * @param  Closure(): void  $authorize
     */
    public function revokeAsAdministrator(GrantRecordData $grant, Authenticatable $actor, Closure $authorize): bool
    {
        return $this->revoke($grant, $actor, RevocationReasonEnum::AdminGrant, $authorize);
    }

    /**
     * @param  (Closure(): void)|null  $authorize
     * @return bool whether the grant is revoked or gone. Incomplete claims leave credentials disabled.
     */
    private function revoke(GrantRecordData $grant, ?Authenticatable $user, RevocationReasonEnum $reason, ?Closure $authorize = null): bool
    {
        $connection = Passport::token()->getConnection();
        PendingRevocationsService::ensureClientLock($grant->clientId);
        // Committed on its own, before the grant write: should a GrantStoreContract that commits on its
        // own keep the grant revoked while the rest rolls back, this claim survives, its lease runs
        // out, and mcp-oauth:complete-revocations completes the revoke from it.
        /** @var PendingRevocationData|bool $operation Laravel 12 types transaction() as mixed */
        $operation = $connection->transaction(function () use ($grant, $reason, $authorize): PendingRevocationData|bool {
            PendingRevocationsService::lockClient($grant->clientId);

            $authorize?->__invoke();

            return PendingRevocationsService::claim($grant, $reason, fn (): bool => $this->hasActiveGrant($grant))
                ?? $this->disableIfActive($grant, $reason);
        });

        if (is_bool($operation)) {
            return $operation;
        }

        $user = $operation->isNew ? $user : null;

        try {
            $revokedGrant = $this->complete($operation, $user);
        } catch (Throwable $transactionFailure) {
            // Commit the Passport revocation on its own so the credentials cannot be used meanwhile.
            $connection->transaction(function () use ($grant): void {
                PendingRevocationsService::lockClient($grant->clientId);
                $this->revokeGrantTokens->revokePassportCredentials($grant);
            });

            // Still active: the grant write rolled back with the rest, or never ran. Release the claim
            // so a retry starts over; a claim left behind is completed once its lease runs out.
            if ($this->hasActiveGrant($grant)) {
                rescue(static fn () => PendingRevocationsService::close($operation->id()));

                throw $transactionFailure;
            }

            // A store on a connection of its own committed the revoke. Complete it now; should that
            // fail too, the claim stays for mcp-oauth:complete-revocations.
            app(ExceptionHandler::class)->report(new OAuthDiagnosticException('connected app revocation', $transactionFailure));
            $revokedGrant = $this->complete($operation, $user);
        }

        if ($revokedGrant !== null) {
            $this->announce($revokedGrant, $operation->reason, $user);

            return true;
        }

        /** @var bool $isRevoked Laravel 12 types transaction() as mixed */
        $isRevoked = $connection->transaction(function () use ($grant, $operation): bool {
            PendingRevocationsService::lockClient($grant->clientId);

            return $this->disableIfActive($grant, $operation->reason);
        });

        return $isRevoked;
    }

    /** Check and disable under the client lock, including the grant's witness and unused codes. */
    private function disableIfActive(GrantRecordData $grant, RevocationReasonEnum $reason): bool
    {
        if (! $this->hasActiveGrant($grant)) {
            return true;
        }

        $this->revokeGrantTokens->disableCredentials($grant, PendingRevocationsService::reasonForGrant($grant->id) ?? $reason);

        return false;
    }

    /**
     * Completes a claimed operation under the client's lock, in one transaction on Passport's
     * connection, and announces it after the commit when the caller is the command. The grant is
     * written first (an active grant: nothing revoked it, so this operation does), before any
     * binding, token, code or audit write: a product that locks its grant rows and then deletes
     * Passport rows (an account erasure) takes the shared rows in the same order, so the two never
     * deadlock. A grant revoked with the operation's reason was revoked by this operation (see
     * PendingRevocationsService), so it gets the bookkeeping and the one entry; one revoked for another
     * reason, or gone, was revoked or erased elsewhere and gets none. The operation is deleted in the
     * same commit as the entry, and a claim that was taken over finds nothing to do.
     *
     * @internal
     *
     * @return GrantRecordData|null the revoked grant, when this call recorded it
     */
    public function complete(PendingRevocationData $operation, ?Authenticatable $user = null): ?GrantRecordData
    {
        try {
            return $this->completeClaimed($operation, $user);
        } catch (RevocationClaimLostException) {
            return null;
        }
    }

    private function completeClaimed(PendingRevocationData $operation, ?Authenticatable $user): ?GrantRecordData
    {
        /** @var GrantRecordData|null $revokedGrant Laravel 12 types transaction() as mixed */
        $revokedGrant = Passport::token()->getConnection()->transaction(function () use ($operation, $user): ?GrantRecordData {
            PendingRevocationsService::lockClient($operation->clientId);

            if (! PendingRevocationsService::isClaimed($operation->id())) {
                return null;
            }

            $grant = $this->grantStore->find($operation->grantId);

            // A grant read active is recorded only if this write moved it: a revoke on another path or
            // an erasure may win between the read and the write.
            $isRevokedHere = $grant !== null && (! $grant->isRevoked
                ? $this->grantStore->revoke($grant->id, $this->actorOf($grant, $operation->reason, $user), $operation->reason)
                : $grant->revocationReason === $operation->reason);

            if (! $isRevokedHere) {
                PendingRevocationsService::close($operation->id());

                return null;
            }

            // Connected apps revokes the user's own grant, so for that reason the actor is its user.
            $causer = $user ?? ($operation->reason === RevocationReasonEnum::User ? $this->userOf($grant) : null);
            $this->revokeCredentialsAndRecord($grant, $causer, $operation->reason, $operation->id());

            // An erasure may have deleted the claim meanwhile: roll the entry back with the rest.
            if (! PendingRevocationsService::close($operation->id())) {
                throw new RevocationClaimLostException;
            }

            return $grant;
        });

        return $revokedGrant;
    }

    /**
     * Completes an operation whose lease ran out, under a claim of its own; for the command.
     *
     * @internal
     */
    public function completeExpired(#[SensitiveParameter] string $operationId, string $clientId, string $grantId): bool
    {
        $operation = Passport::token()->getConnection()->transaction(static function () use ($operationId, $clientId, $grantId): ?PendingRevocationData {
            PendingRevocationsService::lockClient($clientId);

            return PendingRevocationsService::takeOver($operationId, $clientId, $grantId);
        });
        $revokedGrant = $operation === null ? null : $this->complete($operation);

        if ($revokedGrant === null || $operation === null) {
            return false;
        }

        $this->announce($revokedGrant, $operation->reason);

        return true;
    }

    private function actorOf(GrantRecordData $grant, RevocationReasonEnum $reason, ?Authenticatable $actor = null): ?string
    {
        if ($actor !== null) {
            return PassportUserIdentifier::of($actor);
        }

        return $reason === RevocationReasonEnum::User ? $grant->userIdentifier : null;
    }

    private function announce(GrantRecordData $grant, RevocationReasonEnum $reason, ?Authenticatable $actor = null): void
    {
        $userPseudonym = PassportUserIdentifier::pseudonym($grant->userIdentifier);
        $actorIdentifier = $this->actorOf($grant, $reason, $actor);

        event(new McpGrantRevokedEvent(
            $grant->id, $grant->clientId, $userPseudonym,
            $actorIdentifier === null ? null : PassportUserIdentifier::pseudonym($actorIdentifier),
            $reason, $grant->installation?->installId,
        ));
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
    private function revokeCredentialsAndRecord(GrantRecordData $grant, ?Authenticatable $user, RevocationReasonEnum $reason, #[SensitiveParameter] string $operationId): void
    {
        $this->revokeGrantTokens->execute($grant, $reason);

        $this->auditLogger->record('oauth_grant_revoked', $user, $grant->id, [
            'client_id' => $grant->clientId,
            'redirect_host' => OAuthConsentRecord::redirectHostOfGrant($grant->id),
            'reason' => $reason->value,
            // Correlate retries without publishing the active lease credential to audit sinks.
            'operation_id' => Uuid::uuid5(Uuid::NAMESPACE_OID, 'mcp-oauth:revocation:'.$operationId)->toString(),
            ...($grant->installation === null ? [] : ['install_id' => $grant->installation->installId]),
        ]);
    }
}
