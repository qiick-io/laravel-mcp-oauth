<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Encryption\StringEncrypter;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\McpOAuth\Data\ManagedSigningKeysData;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use RuntimeException;
use SensitiveParameter;

/**
 * Provisions and rotates the issuer's shared signing keys without exporting private files.
 *
 * @internal
 */
final class ManagedSigningKeysService
{
    private const string KEY_RING_ID = 'issuer';

    /** Cover access tokens issued at any previously supported TTL, across all replicas. */
    private const int ROTATION_OVERLAP_MINUTES = BoundedPositiveInt::ACCESS_TOKEN_TTL_MINUTES_MAX;

    public function __construct(private readonly Container $container) {}

    public function keys(): ManagedSigningKeysData
    {
        return $this->loadKeys();
    }

    /** An insert race uses the winner's key ring. Reads always go to the primary. */
    private function loadKeys(): ManagedSigningKeysData
    {
        $existing = $this->keyRing()->first();

        if ($existing !== null) {
            return $this->decrypt($existing->ciphertext);
        }

        $keys = new ManagedSigningKeysData(self::generatePrivateKey());
        $now = Date::now('UTC');

        try {
            $this->keyRing()->insert([
                'id' => self::KEY_RING_ID,
                'revision' => Str::uuid()->toString(),
                'ciphertext' => $this->encrypt($keys),
                'created_at' => $now,
                'updated_at' => $now,
            ]);
        } catch (UniqueConstraintViolationException) {
            return $this->decrypt($this->keyRing()->sole()->ciphertext);
        }

        return $keys;
    }

    /** Compare and swap so concurrent operators cannot replace the same key twice. */
    public function rotate(): void
    {
        $existing = $this->keyRing()->sole();
        $keys = $this->decrypt($existing->ciphertext);

        if ($this->previousPublicKey($keys) !== null) {
            throw new RuntimeException('The previous OAuth signing key is still needed for access tokens. Try again after its overlap ends.');
        }

        $newKeys = new ManagedSigningKeysData(
            self::generatePrivateKey(),
            $keys->publicKey,
            Date::now()->addMinutes(self::ROTATION_OVERLAP_MINUTES)->getTimestamp(),
        );

        $updated = $this->keyRing()->where('revision', $existing->revision)->update([
            'revision' => Str::uuid()->toString(),
            'ciphertext' => $this->encrypt($newKeys),
            'updated_at' => Date::now('UTC'),
        ]);

        if ($updated !== 1) {
            throw new RuntimeException('Another operator rotated the OAuth signing keys.');
        }

    }

    /**
     * Authentication steps in the same MCP request share this snapshot. Only
     * public material goes on the request, where adapters and error reporters can read it.
     *
     * @return non-empty-list<string> Verification PEMs, with the signing key first.
     */
    public function publicKeys(): array
    {
        $memo = McpRequestMemoService::current();

        if ($memo?->publicKeys !== null) {
            return $memo->publicKeys;
        }

        $keys = $this->keys();
        $previousKey = $this->previousPublicKey($keys);
        $publicKeys = $previousKey !== null
            ? [$keys->publicKey, $previousKey]
            : [$keys->publicKey];

        if ($memo !== null) {
            $memo->publicKeys = $publicKeys;
        }

        return $publicKeys;
    }

    private function previousPublicKey(ManagedSigningKeysData $keys): ?string
    {
        return Date::now()->getTimestamp() < ($keys->previousKeyExpiresAt ?? PHP_INT_MIN)
            ? $keys->previousPublicKey : null;
    }

    private function keyRing(): Builder
    {
        $connection = config('passport.connection');

        return DB::connection(is_string($connection) ? $connection : null)
            ->table('oauth_signing_keys')->useWritePdo()->where('id', self::KEY_RING_ID);
    }

    private function encrypt(ManagedSigningKeysData $keys): string
    {
        return $this->container->make(StringEncrypter::class)->encryptString(json_encode([
            'private_key' => $keys->privateKey(),
            'previous_public_key' => $keys->previousPublicKey,
            'previous_key_expires_at' => $keys->previousKeyExpiresAt,
        ], JSON_THROW_ON_ERROR));
    }

    private function decrypt(#[SensitiveParameter] mixed $ciphertext): ManagedSigningKeysData
    {
        if (! is_string($ciphertext)) {
            throw new RuntimeException('The stored OAuth signing keys have an invalid format.');
        }

        $stored = json_decode($this->container->make(StringEncrypter::class)->decryptString($ciphertext), true, flags: JSON_THROW_ON_ERROR);

        if (! is_array($stored)) {
            throw new RuntimeException('The stored OAuth signing keys have an invalid format.');
        }

        $privateKey = $stored['private_key'] ?? null;
        $previousKey = $stored['previous_public_key'] ?? null;
        $previousExpiry = $stored['previous_key_expires_at'] ?? null;

        if (! is_string($privateKey)) {
            throw new RuntimeException('The stored OAuth signing keys have an invalid format.');
        }

        if ($previousKey === null && $previousExpiry === null) {
            return new ManagedSigningKeysData($privateKey);
        }

        if (! is_string($previousKey) || ! is_int($previousExpiry)) {
            throw new RuntimeException('The stored previous OAuth signing key has an invalid format.');
        }

        return new ManagedSigningKeysData($privateKey, $previousKey, $previousExpiry);
    }

    private static function generatePrivateKey(): string
    {
        $key = openssl_pkey_new(['private_key_bits' => ManagedSigningKeysData::minimumRsaBits()])
            ?: throw new RuntimeException('Could not generate an OAuth signing key.');

        openssl_pkey_export($key, $privateKey);

        if (! is_string($privateKey)) {
            throw new RuntimeException('Could not export a generated OAuth signing key.');
        }

        return $privateKey;
    }
}
