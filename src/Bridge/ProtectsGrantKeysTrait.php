<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use Defuse\Crypto\Key;
use League\OAuth2\Server\CryptKeyInterface;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * Keeps League's working keys available during grant operations and opaque at rest.
 *
 * @internal
 */
trait ProtectsGrantKeysTrait
{
    private ?SensitiveParameterValue $tokenEncryptionKey = null;

    public function setPrivateKey(#[SensitiveParameter] CryptKeyInterface $privateKey): void
    {
        parent::setPrivateKey($privateKey instanceof ManagedPassportCryptKey ? $privateKey : new ProtectedPassportCryptKey($privateKey));
    }

    public function setEncryptionKey(#[SensitiveParameter] Key|string|null $key = null): void
    {
        $this->tokenEncryptionKey = new SensitiveParameterValue($key);
    }

    protected function encrypt(#[SensitiveParameter] string $unencryptedData): string
    {
        return GrantCryptService::encryptPayload($unencryptedData, $this->encryptionKey());
    }

    protected function decrypt(#[SensitiveParameter] string $encryptedData): string
    {
        return GrantCryptService::decryptPayload($encryptedData, $this->encryptionKey());
    }

    private function encryptionKey(): Key|string|null
    {
        /** @var Key|string|null $key */
        $key = $this->tokenEncryptionKey?->getValue();

        return $key;
    }
}
