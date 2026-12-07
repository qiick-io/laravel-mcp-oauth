<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use DateTimeImmutable;
use Laravel\Passport\Bridge\AccessToken;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use League\OAuth2\Server\CryptKeyInterface;
use LogicException;
use Qiick\McpOAuth\Data\ManagedSigningKeysData;
use SensitiveParameter;

/**
 * Keeps Passport's claims and identifies the published key used for the signature.
 *
 * @internal
 */
final class ManagedPassportAccessToken extends AccessToken
{
    private ManagedPassportCryptKey $managedKey;

    public function setPrivateKey(#[SensitiveParameter] CryptKeyInterface $privateKey): void
    {
        if (! $privateKey instanceof ManagedPassportCryptKey) {
            throw new LogicException('A managed access token requires the issuer signing key.');
        }

        $this->managedKey = $privateKey;
    }

    public function toString(): string
    {
        // Take the PEM and its kid from a single read even if another replica rotates now.
        $keys = $this->managedKey->signingKeys();
        $configuration = Configuration::forAsymmetricSigner(
            new Sha256,
            InMemory::plainText($keys->privateKey),
            InMemory::plainText($keys->publicKey),
        );
        $clientIdentifier = $this->getClient()->getIdentifier();
        $now = new DateTimeImmutable;

        return $configuration->builder()
            ->withHeader('kid', ManagedSigningKeysData::jwk($keys->publicKey)['kid'])
            ->permittedFor($clientIdentifier)
            ->identifiedBy($this->getIdentifier())
            ->issuedAt($now)
            ->canOnlyBeUsedAfter($now)
            ->expiresAt($this->getExpiryDateTime())
            ->relatedTo($this->getUserIdentifier() ?? $clientIdentifier)
            ->withClaim('scopes', $this->getScopes())
            ->getToken($configuration->signer(), $configuration->signingKey())
            ->toString();
    }
}
