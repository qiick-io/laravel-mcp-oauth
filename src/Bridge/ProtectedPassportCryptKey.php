<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\CryptKeyInterface;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * Preserves Passport's configured key behaviour without exposing the loaded key or passphrase.
 *
 * @internal
 */
final class ProtectedPassportCryptKey extends CryptKey
{
    private readonly SensitiveParameterValue $key;

    public function __construct(#[SensitiveParameter] CryptKeyInterface $key)
    {
        $this->key = new SensitiveParameterValue($key);
    }

    public function getKeyContents(): string
    {
        return $this->key()->getKeyContents();
    }

    public function getKeyPath(): string
    {
        return $this->key()->getKeyPath();
    }

    public function getPassPhrase(): ?string
    {
        return $this->key()->getPassPhrase();
    }

    private function key(): CryptKeyInterface
    {
        /** @var CryptKeyInterface $key */
        $key = $this->key->getValue();

        return $key;
    }
}
