<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use League\OAuth2\Server\CryptKey;
use Qiick\McpOAuth\Data\ManagedSigningKeysData;
use Qiick\McpOAuth\Services\ManagedSigningKeysService;

/**
 * Supplies Passport's key lazily so an existing worker sees rotations without restarting.
 *
 * @internal
 */
final class ManagedPassportCryptKey extends CryptKey
{
    /** @param 'private'|'public' $type */
    public function __construct(private readonly ManagedSigningKeysService $keys, private readonly string $type) {}

    public function signingKeys(): ManagedSigningKeysData
    {
        return $this->keys->keys();
    }

    public function getKeyContents(): string
    {
        $keys = $this->signingKeys();

        return $this->type === 'private' ? $keys->privateKey() : $keys->publicKey;
    }

    public function getKeyPath(): string
    {
        return '';
    }

    public function getPassPhrase(): ?string
    {
        return null;
    }
}
