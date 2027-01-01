<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Defuse\Crypto\Key;
use Illuminate\Support\Facades\Log;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Bridge\GrantCryptService;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Models\OAuthAuthCodeExchange;
use Qiick\McpOAuth\Services\PendingRevocationsService;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * An authorization code came back after it was consumed: revoke every token
 * issued with it (RFC 6749 §4.1.2, RFC 9700 §4.5), because a second
 * presentation means the code leaked.
 *
 * The tokens issued with a code are the tokens bound to the grant it was
 * issued for ({@see OAuthAuthCodeExchange}), refreshed ones included. The
 * product grant is revoked before its local witness and tokens. Pending codes
 * carry an expiry and cannot trigger replay revocation before consumption.
 *
 * @internal
 */
final class RevokeAuthCodeTokensAction
{
    private readonly SensitiveParameterValue $tokenEncryptionKey;

    public function __construct(
        private readonly GrantStoreContract $grantStore,
        private readonly RevokeGrantTokensAction $revokeGrantTokens,
        #[SensitiveParameter] Key|string $tokenEncryptionKey,
    ) {
        $this->tokenEncryptionKey = new SensitiveParameterValue($tokenEncryptionKey);
    }

    public function execute(string $authCodeId): void
    {
        $exchange = OAuthAuthCodeExchange::query()->useWritePdo()->find($authCodeId);
        $grant = $exchange === null || $exchange->expires_at !== null ? null : $this->grantStore->find($exchange->grant_id);

        if ($grant === null) {
            return;
        }

        PendingRevocationsService::ensureClientLock($grant->clientId);
        $connection = Passport::token()->getConnection();
        $connection->transaction(function () use ($grant, $connection): void {
            PendingRevocationsService::lockClient($grant->clientId);
            $currentGrant = $this->grantStore->find($grant->id);

            if ($currentGrant === null || ($currentGrant->isRevoked && $currentGrant->revocationReason !== RevocationReasonEnum::Reuse)) {
                return;
            }

            $isRevokedHere = ! $currentGrant->isRevoked && $this->grantStore->revoke($grant->id, null, RevocationReasonEnum::Reuse);

            if ($isRevokedHere || $currentGrant->isRevoked) {
                $this->revokeGrantTokens->execute($currentGrant, RevocationReasonEnum::Reuse);
            }

            if ($isRevokedHere) {
                $connection->afterCommit(static fn () => Log::warning('MCP OAuth authorization code presented again: its tokens and grant are revoked.', [
                    'client_id' => $grant->clientId,
                    'grant_id' => $grant->id,
                ]));
            }
        });
    }

    /**
     * League checks expiry before it asks whether a code was used, so a code
     * replayed after it expired never reaches OneShotAuthCodeRepository. The
     * token endpoint passes such a code here, after league has decrypted it
     * and found it expired; it is decrypted again with the same key.
     */
    public function executeForExpiredCode(#[SensitiveParameter] string $encryptedAuthCode): void
    {
        /** @var Key|string $tokenEncryptionKey */
        $tokenEncryptionKey = $this->tokenEncryptionKey->getValue();
        /** @var array{auth_code_id?: mixed} $payload league's own payload */
        $payload = json_decode(GrantCryptService::decryptPayload($encryptedAuthCode, $tokenEncryptionKey), true);
        $authCodeId = $payload['auth_code_id'] ?? null;

        if (is_string($authCodeId)) {
            $this->execute($authCodeId);
        }
    }
}
