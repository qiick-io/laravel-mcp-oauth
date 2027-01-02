<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use League\OAuth2\Server\CryptKey;
use Qiick\McpOAuth\Data\ManagedSigningKeysData;
use Qiick\McpOAuth\Services\ManagedSigningKeysService;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * Supplies Passport's key lazily so an existing worker sees rotations without restarting.
 *
 * @internal
 */
final class ManagedPassportCryptKey extends CryptKey
{
    private readonly SensitiveParameterValue $keys;

    /** @param 'private'|'public' $type */
    public function __construct(#[SensitiveParameter] ManagedSigningKeysService $keys, private readonly string $type)
    {
        $this->keys = new SensitiveParameterValue($keys);
    }

    public function signingKeys(): ManagedSigningKeysData
    {
        /** @var ManagedSigningKeysService $keys */
        $keys = $this->keys->getValue();

        return $keys->keys();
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
