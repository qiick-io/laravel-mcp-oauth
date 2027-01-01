<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use Defuse\Crypto\Key;
use League\OAuth2\Server\CryptTrait;
use SensitiveParameter;

/**
 * Runs League's token encryption with a short-lived key holder.
 *
 * @internal
 */
final class GrantCryptService
{
    use CryptTrait;

    private function __construct(#[SensitiveParameter] Key|string|null $key)
    {
        $this->setEncryptionKey($key);
    }

    public static function encryptPayload(#[SensitiveParameter] string $unencryptedData, #[SensitiveParameter] Key|string|null $key): string
    {
        return (new self($key))->encrypt($unencryptedData);
    }

    public static function decryptPayload(#[SensitiveParameter] string $encryptedData, #[SensitiveParameter] Key|string|null $key): string
    {
        return (new self($key))->decrypt($encryptedData);
    }
}
