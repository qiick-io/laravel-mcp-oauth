<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Defuse\Crypto\Encoding;
use Defuse\Crypto\Key;
use Illuminate\Contracts\Encryption\Encrypter;
use Laravel\Passport\Passport;

/**
 * Shares the League token key between issuance, exchange and revocation.
 *
 * @internal
 */
final class TokenEncryptionKeyService
{
    private const string HKDF_INFO = 'qiick/laravel-mcp-oauth:token-encryption:v1';

    public static function resolve(Encrypter $encrypter): Key|string
    {
        $keyMaterial = Passport::tokenEncryptionKey($encrypter);

        if (Passport::$tokenEncryptionKeyCallback !== null) {
            return $keyMaterial;
        }

        // Passport's default is Laravel's decoded, current application key.
        // Defuse imports derived key bytes through its checksummed encoding.
        $keyBytes = hash_hkdf('sha256', $keyMaterial, Key::KEY_BYTE_SIZE, self::HKDF_INFO);

        return Key::loadFromAsciiSafeString(Encoding::saveBytesToChecksummedAsciiSafeString(Key::KEY_CURRENT_VERSION, $keyBytes));
    }
}
