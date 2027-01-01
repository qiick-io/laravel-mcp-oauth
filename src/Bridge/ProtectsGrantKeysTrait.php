<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use League\OAuth2\Server\CryptKeyInterface;
use SensitiveParameter;

/**
 * Keeps League's working keys available during grant operations and opaque at rest.
 *
 * @internal
 */
trait ProtectsGrantKeysTrait
{
    use ProtectsTokenEncryptionKeyTrait;

    public function setPrivateKey(#[SensitiveParameter] CryptKeyInterface $privateKey): void
    {
        parent::setPrivateKey($privateKey instanceof ManagedPassportCryptKey ? $privateKey : new ProtectedPassportCryptKey($privateKey));
    }
}
