<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use Closure;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Laravel\Passport\Bridge\RefreshTokenRepository;
use Laravel\Passport\Passport;
use Laravel\Passport\RefreshToken;
use Laravel\Passport\Token;
use League\OAuth2\Server\Exception\OAuthServerException;
use Qiick\McpOAuth\Actions\RevokeConnectedAppAction;
use Qiick\McpOAuth\Actions\StartConsentRetentionAction;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpRefreshTokenReusedEvent;
use Qiick\McpOAuth\Internal\ConsumedAuthCodeGrant;
use Qiick\McpOAuth\Internal\GrantBindingColumn;
use Qiick\McpOAuth\Internal\KeysetPages;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\InstallationGrantLifetimeService;
use Qiick\McpOAuth\Services\PendingRevocationsService;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * Passport refresh-token bridge with atomic reuse detection.
 *
 * A successful rotation updates `revoked = false → true` (one row) under
 * `SELECT … FOR UPDATE`. Zero rows means reuse or a race loser: the family
 * (access + refresh + grant) is revoked with {@see RevocationReasonEnum::Reuse},
 * then this method throws {@see OAuthServerException::invalidRefreshToken()}
 * so League’s RefreshTokenGrant cannot issue a new AT/RT pair afterward.
 * After a CAS win, the bound grant is re-checked (ignoring the AT revoked
 * flag League sets just before this call); a concurrent family revoke aborts
 * issuance the same way. Client-facing hints stay opaque (same as League’s
 * “Token has been revoked”); path details go to logs and audit events only.
 * {@see isRefreshTokenRevoked()} also refuses a live refresh whose access
 * token has no active bound grant.
 * {@see rotate()} makes the whole rotation one transaction. What a refusal must
 * still commit (the family revoke, an expiry) then runs after its rollback.
 *
 * @internal
 */
final class FamilyRevokingRefreshTokenRepository extends RefreshTokenRepository
{
    /**
     * Opaque hint shared by every invalid_grant from this repository (and
     * aligned with League’s revoked-refresh path). Distinct hints would let
     * a client tell reuse apart from concurrent family revoke.
     */
    private const string CLIENT_INVALID_REFRESH_HINT = 'Token has been revoked';

    private readonly SensitiveParameterValue $config;

    private bool $isRotating = false;

    /** @var (Closure(): void)|null what a refused rotation must still commit */
    private ?Closure $refusalWork = null;

    public function __construct(
        Dispatcher $events,
        private readonly GrantStoreContract $grantStore,
        #[SensitiveParameter] ConfigRepository $config,
        private readonly GrantBindingsService $grantBindings,
    ) {
        parent::__construct($events);
        $this->config = new SensitiveParameterValue($config);
    }

    /**
     * Runs the writes of one refresh, all or nothing, on Passport's connection.
     *
     * The binding of the grant that {@see isRefreshTokenRevoked()} verified is
     * locked first: revocation and erasure take it before the tokens too, so the
     * three wait for one another instead of deadlocking. As the first statement
     * it also keeps the grant checks that follow current, because under
     * REPEATABLE READ the snapshot is only taken after the wait.
     *
     * @internal
     *
     * @template TResult
     *
     * @param  Closure(): TResult  $rotation
     * @return TResult
     *
     * @throws OAuthServerException when the rotation is refused
     */
    public function rotate(Closure $rotation): mixed
    {
        $grantId = app(ConsumedAuthCodeGrant::class)->grantId();
        $this->isRotating = true;

        try {
            /** @var TResult $result Laravel 12 types transaction() as mixed */
            $result = Passport::token()->getConnection()->transaction(static function () use ($grantId, $rotation): mixed {
                if ($grantId === null || ! GrantBindingsService::lock($grantId)) {
                    // Erased since the validation.
                    throw OAuthServerException::invalidRefreshToken(self::CLIENT_INVALID_REFRESH_HINT);
                }

                return $rotation();
            });

            return $result;
        } catch (OAuthServerException $refusal) {
            $this->refusalWork?->__invoke();

            throw $refusal;
        } finally {
            $this->isRotating = false;
            $this->refusalWork = null;
        }
    }

    /**
     * {@inheritdoc}
     *
     * @throws OAuthServerException when CAS misses or the bound grant is already revoked
     */
    public function revokeRefreshToken(string $tokenId): void
    {
        // The conditional UPDATE is the compare-and-set: a concurrent rotator
        // waits on the row lock the winner's UPDATE holds, then re-reads the
        // row and matches nothing (PostgreSQL READ COMMITTED, InnoDB's
        // locking read; SQLite serialises writers), or fails with a
        // serialisation error under PostgreSQL REPEATABLE READ. Either way at
        // most one rotation succeeds, so no separate lock is taken.
        $affectedRows = Passport::refreshToken()->newQuery()
            ->whereKey($tokenId)
            ->where('revoked', false)
            ->update(['revoked' => true]);

        if ($affectedRows === 0) {
            $this->commitDespiteRefusal(fn () => $this->revokeFamilyForRefreshToken($tokenId));
            Log::warning('MCP OAuth refresh refused: reuse or race (CAS miss).');

            throw OAuthServerException::invalidRefreshToken(self::CLIENT_INVALID_REFRESH_HINT);
        }

        // League revokes the old access token before this call; when a binding
        // is present, only the grant status tells us a concurrent loser already
        // ran family revoke. Unbound tokens skip this (binding listener PR).
        $grantId = $this->grantIdFromBinding(
            $this->accessTokenForRefreshToken($tokenId)?->getAttribute($this->bindingColumn()),
        );

        $grant = $grantId === null ? null : $this->grantStore->find($grantId);

        if ($grantId !== null && $grant?->isRevoked !== false) {
            Log::warning('MCP OAuth refresh refused: bound grant already revoked.');

            throw OAuthServerException::invalidRefreshToken(self::CLIENT_INVALID_REFRESH_HINT);
        }

        if ($grant?->installation !== null) {
            if (InstallationGrantLifetimeService::hasExpired($grant, $this->config())) {
                $this->commitDespiteRefusal(static fn () => app(RevokeConnectedAppAction::class)->expire($grant));

                throw OAuthServerException::invalidRefreshToken(self::CLIENT_INVALID_REFRESH_HINT);
            }

        }

        if ($grant !== null) {
            if ($this->grantBindings->activeFor($grant) === null) {
                throw OAuthServerException::invalidRefreshToken(self::CLIENT_INVALID_REFRESH_HINT);
            }

            app(ConsumedAuthCodeGrant::class)->record($grant->id);
        }
    }

    /**
     * Work that outlives the refusal it belongs to. Inside a rotation it waits
     * for the rollback, which would undo it.
     *
     * @param  Closure(): void  $work
     */
    private function commitDespiteRefusal(Closure $work): void
    {
        if ($this->isRotating) {
            $this->refusalWork = $work;

            return;
        }

        $work();
    }

    /**
     * {@inheritdoc}
     *
     * Missing → true. Already revoked, or an access token without an active
     * bound grant → family revoke, then true.
     */
    public function isRefreshTokenRevoked(string $tokenId): bool
    {
        /** @var RefreshToken|null $refreshToken */
        $refreshToken = Passport::refreshToken()->newQuery()->useWritePdo()->whereKey($tokenId)->first();

        if ($refreshToken === null) {
            return true;
        }

        $grant = $refreshToken->getAttribute('revoked') === true
            ? null
            : $this->activeBoundGrant($refreshToken->getAttribute('access_token_id'));

        if ($grant === null) {
            $this->revokeFamilyForRefreshToken($tokenId);

            return true;
        }

        if (InstallationGrantLifetimeService::hasExpired($grant, $this->config())) {
            app(RevokeConnectedAppAction::class)->expire($grant);

            return true;
        }

        if ($this->grantBindings->activeFor($grant) === null) {
            return true;
        }

        // Passport can leave the old refresh token in place, skipping the CAS
        // hook. Record the verified grant here before League revokes its access token.
        app(ConsumedAuthCodeGrant::class)->record($grant->id);

        return false;
    }

    /**
     * Revokes every access token sharing (client, user, binding), their refresh
     * tokens, and the bound grant. A purged access token still revokes refresh
     * tokens that point at its id. Public for the RFC 7009 revoke endpoint
     * (RevokeTokenAction).
     */
    public function revokeFamilyForRefreshToken(string $refreshTokenId): void
    {
        /** @var RefreshToken|null $refreshToken */
        $refreshToken = Passport::refreshToken()->newQuery()->useWritePdo()->whereKey($refreshTokenId)->first();

        if ($refreshToken === null) {
            return;
        }

        $accessTokenId = $refreshToken->getAttribute('access_token_id');

        // Passport's column is not null, but a custom refresh-token model may
        // allow it: `where(..., null)` would become `whereNull` and revoke the
        // orphaned refresh tokens of every user.
        if ($accessTokenId === null) {
            return;
        }

        /** @var Token|null $accessToken */
        $accessToken = Passport::token()->newQuery()->useWritePdo()->whereKey($accessTokenId)->first();

        if ($accessToken === null) {
            Passport::refreshToken()->newQuery()
                ->where('access_token_id', $accessTokenId)
                ->update(['revoked' => true]);

            return;
        }

        $bindingColumn = $this->bindingColumn();
        $bindingValue = $accessToken->getAttribute($bindingColumn);
        /** @var string $clientId non-null uuid column in Passport's schema */
        $clientId = $accessToken->getAttribute('client_id');
        /** @var int|string|null $userIdentifier */
        $userIdentifier = $accessToken->getAttribute('user_id');

        $familyQuery = Passport::token()->newQuery()->useWritePdo()
            ->where('client_id', $clientId)
            ->where('user_id', $userIdentifier);

        if ($bindingValue === null) {
            $familyQuery->whereNull($bindingColumn);
        } else {
            $familyQuery->where($bindingColumn, $bindingValue);
        }

        PendingRevocationsService::ensureClientLock($clientId);
        $connection = Passport::token()->getConnection();
        $connection->transaction(function () use ($familyQuery, $bindingValue, $clientId, $userIdentifier, $refreshTokenId, $connection): void {
            PendingRevocationsService::lockClient($clientId);

            if (! Passport::refreshToken()->newQuery()->whereKey($refreshTokenId)->exists()) {
                return;
            }

            $bindingKey = $this->grantIdFromBinding($bindingValue);
            $grant = $bindingKey === null ? null : $this->grantStore->find($bindingKey);
            $grantId = $grant->id ?? $bindingKey;
            $shouldRetireBinding = $bindingKey !== null && $grant?->revocationReason !== RevocationReasonEnum::Expired;
            $canRevokeGrant = $shouldRetireBinding && $grantId !== null && Str::isUuid($grantId);

            // Take the product grant lock before any writes to bindings or tokens.
            if ($canRevokeGrant) {
                $this->grantStore->revoke($grantId, null, RevocationReasonEnum::Reuse);
            }

            if ($shouldRetireBinding) {
                GrantBindingsService::retire(GrantBindingsService::query()->where('passport_binding_key', $bindingKey)
                    ->where('client_id', $clientId)->where('user_identifier', $userIdentifier), RevocationReasonEnum::Reuse);
            }

            // shortcut: the id set is read whole, in one statement, so every write acts on one snapshot; page this read too if a family ever outgrows one result set.
            $revokedTokenCount = $this->revokeFamilyTokens(KeysetPages::current()->chunks($familyQuery->pluck('id')->all()));

            // A purged grant may leave an internal binding key. Only a public grant UUID can enter the event.
            if ($canRevokeGrant) {
                if ($grant !== null) {
                    app(StartConsentRetentionAction::class)->execute($grant->id, $grant->revokedAt);
                }

                $connection->afterCommit(fn () => $this->events->dispatch(new McpRefreshTokenReusedEvent(
                    clientId: $clientId,
                    userIdentifier: PassportUserIdentifier::pseudonym((string) $userIdentifier),
                    grantId: $grantId,
                    revokedTokenCount: $revokedTokenCount,
                    installId: $grant?->installation?->installId,
                )));
            }
        });
    }

    /**
     * Revokes the family's refresh and access tokens under the caller's primary
     * transaction, a page of ids per statement, and returns how many were still
     * live. Every refresh token before any access token: erasure and revocation
     * lock in that order.
     *
     * @param  list<list<mixed>>  $familyAccessTokenPages
     */
    private function revokeFamilyTokens(array $familyAccessTokenPages): int
    {
        $revokedTokenCount = 0;

        foreach ($familyAccessTokenPages as $familyAccessTokenIds) {
            $revokedTokenCount += Passport::refreshToken()->newQuery()
                ->whereIn('access_token_id', $familyAccessTokenIds)
                ->where('revoked', false)
                ->update(['revoked' => true]);
        }

        foreach ($familyAccessTokenPages as $familyAccessTokenIds) {
            $revokedTokenCount += Passport::token()->newQuery()
                ->whereIn('id', $familyAccessTokenIds)
                ->where('revoked', false)
                ->update(['revoked' => true]);
        }

        return $revokedTokenCount;
    }

    /**
     * refresh is usable only while its access token is live and carries
     * a binding to a grant that {@see GrantStoreContract::find()} still reports as
     * not revoked.
     */
    private function activeBoundGrant(mixed $accessTokenId): ?GrantRecordData
    {
        /** @var Token|null $accessToken */
        $accessToken = Passport::token()->newQuery()->useWritePdo()->whereKey($accessTokenId)->first();

        if ($accessToken === null || $accessToken->getAttribute('revoked') === true) {
            return null;
        }

        $grantId = $this->grantIdFromBinding($accessToken->getAttribute($this->bindingColumn()));
        $grant = $grantId === null ? null : $this->grantStore->find($grantId);
        /** @var int|string|null $userIdentifier Passport stores a bigint unless the product overrides it. */
        $userIdentifier = $accessToken->getAttribute('user_id');

        if ($grant?->isRevoked !== false || $grant->clientId !== $accessToken->getAttribute('client_id')
            || $grant->userIdentifier !== (string) $userIdentifier) {
            return null;
        }

        return $grant;
    }

    /**
     * Only called after a CAS win, so the refresh token row exists.
     */
    private function accessTokenForRefreshToken(string $refreshTokenId): ?Token
    {
        $accessTokenId = Passport::refreshToken()->newQuery()->useWritePdo()->whereKey($refreshTokenId)->value('access_token_id');

        /** @var Token|null $accessToken */
        $accessToken = Passport::token()->newQuery()->useWritePdo()->whereKey($accessTokenId)->first();

        return $accessToken;
    }

    private function bindingColumn(): string
    {
        return GrantBindingColumn::from($this->config());
    }

    private function config(): ConfigRepository
    {
        /** @var ConfigRepository $config */
        $config = $this->config->getValue();

        return $config;
    }

    /**
     * Products write {@see GrantStoreContract::bindingKey()} into the binding column;
     * that value must be resolvable with {@see GrantStoreContract::find()} (typically
     * the grant's public UUID, or an integer key).
     */
    private function grantIdFromBinding(mixed $bindingValue): ?string
    {
        if (is_string($bindingValue) && $bindingValue !== '') {
            return $bindingValue;
        }

        if (is_int($bindingValue)) {
            return (string) $bindingValue;
        }

        return null;
    }
}
