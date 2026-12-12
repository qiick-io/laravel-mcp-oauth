<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Contracts\Events\Dispatcher;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Laravel\Passport\RefreshToken;
use Laravel\Passport\Token;
use League\OAuth2\Server\CryptTrait;
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;
use Qiick\McpOAuth\Bridge\FamilyRevokingRefreshTokenRepository;
use Qiick\McpOAuth\Bridge\McpResourceServer;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpTokenRevokedEvent;
use Qiick\McpOAuth\Internal\GrantBindingColumn;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Throwable;

/**
 * A client revokes one of its tokens (RFC 7009 §2.1):
 *
 * - **refresh token:** every access token of its family (same client, user
 *   and grant binding) is revoked, the family's refresh tokens are removed,
 *   and the grant is revoked with {@see RevocationReasonEnum::Client}, in one
 *   transaction on Passport's connection with its `oauth_grant_revoked`
 *   audit entry ({@see AuditLoggerContract});
 * - **access token:** that token is revoked and the refresh tokens issued
 *   with it are removed (RFC 7009 allows it); the grant stays.
 *
 * Refresh tokens are removed rather than marked revoked: a revoked refresh
 * token presented later is read as reuse by FamilyRevokingRefreshTokenRepository
 * and would revoke the family again under RevocationReasonEnum::Reuse. A removed
 * one is simply unknown, so the client's own revocation is never
 * mistaken for theft.
 *
 * A refresh token is judged as the token endpoint would judge it: expired or
 * unknown changes nothing (RFC 7009 §2.2); a rotated one, already revoked,
 * is reuse and revokes its family under RevocationReasonEnum::Reuse through
 * FamilyRevokingRefreshTokenRepository, so presenting a stolen token here
 * leaves the same theft signal as presenting it at `oauth/token`. Any other
 * token that is unknown, dead, forged or another client's changes nothing,
 * and the endpoint answers 200 either way. The `token_type_hint` is not
 * needed: a refresh token is the one that decrypts.
 *
 * @internal
 */
final class RevokeTokenAction
{
    use CryptTrait;

    public function __construct(
        private readonly GrantStoreContract $grantStore,
        private readonly FamilyRevokingRefreshTokenRepository $familyRevokingRefreshTokens,
        private readonly McpResourceServer $resourceServer,
        private readonly ConfigRepository $config,
        private readonly Dispatcher $events,
        private readonly AuditLoggerContract $auditLogger,
        string $tokenEncryptionKey,
    ) {
        $this->setEncryptionKey($tokenEncryptionKey);
    }

    public function execute(Client $client, string $token, ServerRequestInterface $psrRequest): void
    {
        $refreshTokenPayload = $this->refreshTokenPayloadOf($token);

        if ($refreshTokenPayload !== null) {
            $this->revokeRefreshToken($client, $refreshTokenPayload);

            return;
        }

        $this->revokeAccessToken($client, $token, $psrRequest);
    }

    /**
     * @param  array{client_id: string, refresh_token_id: string, access_token_id: string, expire_time: int}  $refreshTokenPayload
     */
    private function revokeRefreshToken(Client $client, array $refreshTokenPayload): void
    {
        // Another client's token, or one league would refuse as expired: nothing to do.
        if ($refreshTokenPayload['client_id'] !== $client->getKey() || $refreshTokenPayload['expire_time'] < time()) {
            return;
        }

        /** @var RefreshToken|null $refreshToken */
        $refreshToken = Passport::refreshToken()->newQuery()->useWritePdo()->find($refreshTokenPayload['refresh_token_id']);

        // Unknown, or already revoked through this endpoint (its row is deleted).
        if ($refreshToken === null) {
            return;
        }

        // A rotated token coming back is reuse here too, as at the token endpoint:
        // the theft signal (RevocationReasonEnum::Reuse, McpRefreshTokenReusedEvent) is kept.
        if ($refreshToken->getAttribute('revoked') === true) {
            $this->familyRevokingRefreshTokens->revokeFamilyForRefreshToken($refreshTokenPayload['refresh_token_id']);

            return;
        }

        $accessToken = Passport::token()->newQuery()->useWritePdo()->find($refreshTokenPayload['access_token_id']);

        if (! $accessToken instanceof Token) {
            return;
        }

        // The family, the audit entry and the grant together or not at all,
        // holding the client's row lock so a concurrent revoke of the same
        // family runs after this one and finds its refresh token gone. The
        // grant is written last (AuditLoggerContract): a failure before it leaves the
        // grant active, even in a GrantStoreContract that commits on its own, so a
        // retry finds and records it. The event follows the commit.
        $grantBeingRevoked = null;

        try {
            /** @var array{grant: GrantRecordData|null, revokedTokenCount: int}|null $revocation Laravel 12 types transaction() as mixed */
            $revocation = Passport::token()->getConnection()->transaction(function () use ($accessToken, $refreshTokenPayload, &$grantBeingRevoked): ?array {
                GrantBindingsService::lockClientForRevocation(self::ownerOf($accessToken)['client_id']);

                if (! Passport::refreshToken()->newQuery()->whereKey($refreshTokenPayload['refresh_token_id'])->exists()) {
                    return null;
                }

                $revokedTokenCount = $this->revokeFamilyTokens($accessToken);
                $grant = $this->boundGrantOf($accessToken);

                if ($grant !== null) {
                    $this->recordGrantRevokedByClient($grant);
                    $grantBeingRevoked = $grant;
                    $this->grantStore->revoke($grant->id, null, RevocationReasonEnum::Client);
                }

                return ['grant' => $grant, 'revokedTokenCount' => $revokedTokenCount];
            });
        } catch (Throwable $transactionFailure) {
            // A GrantStoreContract on a connection of its own committed the revoke,
            // then Passport's transaction failed (its commit): the grant cannot
            // be un-revoked, so its family and its one entry are written again
            // and the revoke completes. Anything else is rethrown untouched.
            if ($grantBeingRevoked === null || $this->hasActiveGrant($grantBeingRevoked)) {
                throw $transactionFailure;
            }

            app(ExceptionHandler::class)->report($transactionFailure);
            $revokedGrant = $grantBeingRevoked;
            /** @var array{grant: GrantRecordData, revokedTokenCount: int} $revocation */
            $revocation = Passport::token()->getConnection()->transaction(function () use ($accessToken, $revokedGrant): array {
                GrantBindingsService::lockClientForRevocation($revokedGrant->clientId);
                $revokedTokenCount = $this->revokeFamilyTokens($accessToken);
                $this->recordGrantRevokedByClient($revokedGrant);

                return ['grant' => $revokedGrant, 'revokedTokenCount' => $revokedTokenCount];
            });
        }

        if ($revocation === null) {
            return;
        }

        $this->dispatchRevoked($accessToken, $revocation['grant'], 'refresh_token', $revocation['revokedTokenCount']);
    }

    /**
     * Revokes every access token of the family (same client, user and grant
     * binding) and removes its refresh tokens.
     *
     * @return int the tokens revoked or removed
     */
    private function revokeFamilyTokens(Token $accessToken): int
    {
        $bindingColumn = GrantBindingColumn::from($this->config);
        $familyAccessTokenIds = Passport::token()->newQuery()
            ->where('client_id', $accessToken->getAttribute('client_id'))
            ->where('user_id', $accessToken->getAttribute('user_id'))
            ->where($bindingColumn, $accessToken->getAttribute($bindingColumn))
            ->pluck('id')
            ->all();

        /** @var int $removedRefreshTokenCount */
        $removedRefreshTokenCount = Passport::refreshToken()->newQuery()->whereIn('access_token_id', $familyAccessTokenIds)->delete();

        return $removedRefreshTokenCount
            + Passport::token()->newQuery()->whereIn('id', $familyAccessTokenIds)->where('revoked', false)->update(['revoked' => true]);
    }

    private function recordGrantRevokedByClient(GrantRecordData $grant): void
    {
        GrantBindingsService::retire(GrantBindingsService::query()->where('grant_id', $grant->id), RevocationReasonEnum::Client);
        $this->auditLogger->record('oauth_grant_revoked', null, $grant->id, [
            'client_id' => $grant->clientId,
            'redirect_host' => OAuthConsentRecord::redirectHostOfGrant($grant->id),
            'reason' => RevocationReasonEnum::Client->value,
            ...($grant->installation === null ? [] : ['install_id' => $grant->installation->installId]),
        ]);
    }

    private function revokeAccessToken(Client $client, string $token, ServerRequestInterface $psrRequest): void
    {
        try {
            // Signature, expiry and revocation, exactly as /mcp checks them, with
            // a proper Bearer header: the managed verifier accepts nothing else.
            $validatedRequest = $this->resourceServer->validateAuthenticatedRequest(
                $psrRequest->withHeader('Authorization', 'Bearer '.$token),
            );
        } catch (OAuthServerException) {
            return;
        }

        // The row names the client: an RFC 9068 token's `aud`, which League
        // reports as the client id, is the resource.
        $accessToken = Passport::token()->newQuery()->useWritePdo()
            ->whereKey($validatedRequest->getAttribute('oauth_access_token_id'))
            ->where('client_id', $client->getKey())
            ->first();

        if (! $accessToken instanceof Token) {
            return;
        }

        /** @var int $removedRefreshTokenCount */
        $removedRefreshTokenCount = Passport::refreshToken()->newQuery()->where('access_token_id', $accessToken->getKey())->delete();
        $revokedTokenCount = $removedRefreshTokenCount
            + Passport::token()->newQuery()->whereKey($accessToken->getKey())->update(['revoked' => true]);

        $this->dispatchRevoked($accessToken, $this->boundGrantOf($accessToken), 'access_token', $revokedTokenCount);
    }

    /**
     * The client's active grant for this user, when the token is bound to it.
     */
    private function boundGrantOf(Token $accessToken): ?GrantRecordData
    {
        ['client_id' => $clientId, 'user_id' => $userIdentifier] = self::ownerOf($accessToken);
        $bindingColumn = GrantBindingColumn::from($this->config);
        $binding = $accessToken->getAttribute($bindingColumn);
        $grant = is_string($binding) || is_int($binding) ? $this->grantStore->find((string) $binding) : null;

        // The database compares the binding, whatever type the product's key has.
        $isBoundToGrant = $grant !== null && ! $grant->isRevoked && $grant->clientId === $clientId && $grant->userIdentifier === $userIdentifier
            && Passport::token()->newQuery()->useWritePdo()->whereKey($accessToken->getKey())
                ->where($bindingColumn, $this->grantStore->bindingKey($grant))
                ->exists();

        return $isBoundToGrant ? $grant : null;
    }

    private function hasActiveGrant(GrantRecordData $grant): bool
    {
        return $this->grantStore->find($grant->id)?->isRevoked === false;
    }

    /**
     * @return array{client_id: string, user_id: string}
     */
    private static function ownerOf(Token $accessToken): array
    {
        /** @var array{client_id: string, user_id: int|string} $owner Passport writes both on every token */
        $owner = $accessToken->only(['client_id', 'user_id']);

        return ['client_id' => $owner['client_id'], 'user_id' => (string) $owner['user_id']];
    }

    /**
     * @param  'access_token'|'refresh_token'  $tokenType
     */
    private function dispatchRevoked(Token $accessToken, ?GrantRecordData $grant, string $tokenType, int $revokedTokenCount): void
    {
        ['client_id' => $clientId, 'user_id' => $userIdentifier] = self::ownerOf($accessToken);

        $this->events->dispatch(new McpTokenRevokedEvent(
            clientId: $clientId,
            userIdentifier: $userIdentifier,
            grantId: $grant?->id,
            tokenType: $tokenType,
            revokedTokenCount: $revokedTokenCount,
            installId: $grant?->installation?->installId,
        ));
    }

    /**
     * League's refresh tokens are encrypted with Passport's key; anything
     * that does not decrypt is not one.
     *
     * @return array{client_id: string, refresh_token_id: string, access_token_id: string, expire_time: int}|null
     */
    private function refreshTokenPayloadOf(string $token): ?array
    {
        try {
            /** @var array{client_id: string, refresh_token_id: string, access_token_id: string, expire_time: int} $payload league's own refresh-token payload */
            $payload = json_decode($this->decrypt($token), true, flags: JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            return null;
        }

        return $payload;
    }
}
