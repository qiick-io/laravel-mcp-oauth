<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use Defuse\Crypto\Key;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * Keeps League's token encryption key opaque in grants and response objects.
 *
 * @internal
 */
trait ProtectsTokenEncryptionKeyTrait
{
    private ?SensitiveParameterValue $tokenEncryptionKey = null;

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
