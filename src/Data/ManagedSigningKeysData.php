<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

use OpenSSLAsymmetricKey;
use RuntimeException;
use SensitiveParameter;

/**
 * An authenticated key ring. The previous key retains only its public material.
 *
 * @internal
 */
final readonly class ManagedSigningKeysData
{
    /** @var non-empty-string */
    public string $publicKey;

    /** @var non-empty-string */
    public string $privateKey;

    public function __construct(
        #[SensitiveParameter] string $privateKey,
        public ?string $previousPublicKey = null,
        public ?int $previousKeyExpiresAt = null,
    ) {
        $this->privateKey = self::requireKeyMaterial($privateKey);
        $details = self::rsaDetails(openssl_pkey_get_private($this->privateKey));
        $this->publicKey = self::requireKeyMaterial($details['key'] ?? null);
    }

    /** @return array{publicKey: string, privateKey: string, previousPublicKey: ?string, previousKeyExpiresAt: ?int} */
    public function __debugInfo(): array
    {
        return [
            'publicKey' => $this->publicKey,
            'privateKey' => '[redacted]',
            'previousPublicKey' => $this->previousPublicKey,
            'previousKeyExpiresAt' => $this->previousKeyExpiresAt,
        ];
    }

    public static function minimumRsaBits(): int
    {
        return 2_048;
    }

    /** @return array{kty: 'RSA', kid: non-empty-string, use: 'sig', alg: 'RS256', n: string, e: string} */
    public static function jwk(string $pem): array
    {
        $details = self::rsaDetails(openssl_pkey_get_public($pem));

        $parameters = $details['rsa'] ?? null;

        if (! is_array($parameters)) {
            throw new RuntimeException('The stored OAuth verification key is not a usable RSA key.');
        }

        $exponent = self::base64Url(self::requireKeyMaterial($parameters['e'] ?? null));
        $modulus = self::base64Url(self::requireKeyMaterial($parameters['n'] ?? null));
        // RFC 7638 thumbprints hash the required members in lexicographic order.
        $thumbprint = self::base64Url(hash('sha256', json_encode(['e' => $exponent, 'kty' => 'RSA', 'n' => $modulus], JSON_THROW_ON_ERROR), true));

        return ['kty' => 'RSA', 'kid' => $thumbprint, 'use' => 'sig', 'alg' => 'RS256', 'n' => $modulus, 'e' => $exponent];
    }

    /** @return array{key: mixed, rsa: mixed} */
    private static function rsaDetails(OpenSSLAsymmetricKey|false $key): array
    {
        $key = $key ?: throw new RuntimeException('The stored OAuth key cannot be read.');
        $details = openssl_pkey_get_details($key) ?: throw new RuntimeException('The stored OAuth key has no public details.');

        if ($details['type'] !== OPENSSL_KEYTYPE_RSA || $details['bits'] < self::minimumRsaBits()) {
            throw new RuntimeException('The stored OAuth key is not a usable RSA key.');
        }

        return ['key' => $details['key'] ?? null, 'rsa' => $details['rsa'] ?? null];
    }

    /** @return non-empty-string */
    private static function requireKeyMaterial(#[SensitiveParameter] mixed $value): string
    {
        if (! is_string($value) || $value === '') {
            throw new RuntimeException('The stored OAuth key material is empty or invalid.');
        }

        return $value;
    }

    /** @return non-empty-string */
    private static function base64Url(string $value): string
    {
        return self::requireKeyMaterial(rtrim(strtr(base64_encode($value), '+/', '-_'), '='));
    }
}
