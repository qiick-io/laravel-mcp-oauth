<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use DateTimeImmutable;
use Laravel\Passport\Bridge\AccessToken;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use LogicException;
use Qiick\McpOAuth\Data\AccessTokenClaimsData;
use Qiick\McpOAuth\Data\ManagedSigningKeysData;
use RuntimeException;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * Passport's access token, signed with any key source. With claims (a client
 * the package registered) it is an RFC 9068 JWT: `typ` `at+jwt` (§2.1) and
 * `iss`, `exp`, `aud`, `sub`, `client_id`, `iat`, `jti` and `scope` (§2.2).
 * League's `scopes` list stays, because its validator reads it. Without
 * claims it keeps Passport's own claims. A managed key adds its `kid`.
 *
 * @internal
 */
final class McpOAuthAccessToken extends AccessToken
{
    public const string TYPE = 'at+jwt';

    private SensitiveParameterValue $signingKey;

    /**
     * @param  non-empty-string|null  $userIdentifier
     * @param  ScopeEntityInterface[]  $scopes
     */
    public function __construct(?string $userIdentifier, array $scopes, ClientEntityInterface $client, private readonly ?AccessTokenClaimsData $claims, private readonly bool $requiresManagedKey)
    {
        parent::__construct($userIdentifier, $scopes, $client);
    }

    public function setPrivateKey(#[SensitiveParameter] CryptKeyInterface $privateKey): void
    {
        if ($this->requiresManagedKey && ! $privateKey instanceof ManagedPassportCryptKey) {
            throw new LogicException('A managed access token requires the issuer signing key.');
        }

        $this->signingKey = new SensitiveParameterValue($privateKey);
    }

    public function toString(): string
    {
        $keyId = null;
        /** @var CryptKeyInterface $signingKey */
        $signingKey = $this->signingKey->getValue();

        if ($signingKey instanceof ManagedPassportCryptKey) {
            // Take the PEM and its kid from a single read even if another replica rotates now.
            $keys = $signingKey->signingKeys();
            $privateKey = InMemory::plainText($keys->privateKey());
            $keyId = ManagedSigningKeysData::jwk($keys->publicKey)['kid'];
        } else {
            $contents = $signingKey->getKeyContents();

            if ($contents === '') {
                throw new RuntimeException('Private key is empty');
            }

            $privateKey = InMemory::plainText($contents, (string) $signingKey->getPassPhrase());
        }

        // The builder only signs; the verification key is never read here.
        $configuration = Configuration::forAsymmetricSigner(new Sha256, new ProtectedJwtSigningKey($privateKey), InMemory::plainText('empty', 'empty'));
        $clientIdentifier = $this->getClient()->getIdentifier();
        $now = new DateTimeImmutable;
        $builder = $configuration->builder()
            ->identifiedBy($this->getIdentifier())
            ->issuedAt($now)
            ->canOnlyBeUsedAfter($now)
            ->expiresAt($this->getExpiryDateTime())
            ->withClaim('scopes', $this->getScopes());

        if ($keyId !== null) {
            $builder = $builder->withHeader('kid', $keyId);
        }

        if ($this->claims === null) {
            $builder = $builder->permittedFor($clientIdentifier)->relatedTo($this->getUserIdentifier() ?? $clientIdentifier);
        } else {
            $builder = $builder->withHeader('typ', self::TYPE)
                ->issuedBy($this->claims->issuer)
                ->permittedFor($this->claims->audience)
                ->relatedTo($this->claims->subject)
                ->withClaim('client_id', $this->claims->clientId)
                ->withClaim('scope', implode(' ', array_map(static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(), $this->getScopes())));
        }

        return $builder->getToken($configuration->signer(), $configuration->signingKey())->toString();
    }
}
