<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use DateTimeImmutable;
use Laravel\Passport\Bridge\AccessTokenRepository;
use Laravel\Passport\Passport;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Exception;
use Lcobucci\JWT\Token\DataSet;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;
use Qiick\McpOAuth\Data\ManagedSigningKeysData;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Services\ManagedSigningKeysService;

/**
 * Passport's Bearer verification while MCP OAuth is on, in two roles:
 *
 * - Passport's own resource server (`auth:api`, its middleware) refuses every
 *   token of a client the package registered, pre-upgrade ones included: an
 *   MCP token is good for `/mcp` only.
 * - The MCP resource server accepts only RFC 9068 tokens (§2: `typ`
 *   `at+jwt`, `iss`, `exp`, `iat`, `sub`, `client_id`) and hands their
 *   audience list to AccessTokenAuthenticator, which checks the resource.
 *
 * Both refuse an `aud` that is not a list of strings before League reads
 * `aud[0]`. Signature, expiry and revocation stay League's, with the managed
 * key the `kid` names or with the configured public key.
 *
 * @internal
 */
final class PassportBearerValidator implements AuthorizationValidatorInterface
{
    /** The verified token's audience list, for AccessTokenAuthenticator. */
    public const string AUDIENCE_ATTRIBUTE = 'mcp_oauth_audience';

    /**
     * @param  CryptKey|null  $publicKey  the configured key; null for the managed keyring
     * @param  string|null  $issuer  the MCP resource server's issuer; null for Passport's own
     */
    public function __construct(
        private readonly AccessTokenRepository $repository,
        private readonly ManagedSigningKeysService $keys,
        private readonly ?CryptKey $publicKey,
        private readonly ?string $issuer,
    ) {}

    public function validateAuthorization(ServerRequestInterface $request): ServerRequestInterface
    {
        if (preg_match('/^\s*Bearer\s+(\S+)\s*$/iD', $request->getHeaderLine('Authorization'), $metadata) !== 1) {
            throw OAuthServerException::accessDenied('Missing "Bearer" token');
        }

        try {
            $token = (new Parser(new JoseEncoder))->parse($metadata[1]);
        } catch (Exception $exception) {
            throw OAuthServerException::accessDenied('Access token could not be verified', null, $exception);
        }

        // The parser makes only plain tokens; anything else has no audience.
        $claims = $token instanceof UnencryptedToken ? $token->claims() : new DataSet([], '');
        $audience = $claims->get('aud');

        // League indexes `aud[0]` after verifying, and fails on anything else.
        if (! is_array($audience) || $audience === [] || ! array_is_list($audience)
            || $audience !== array_filter($audience, static fn (mixed $value): bool => is_string($value) && $value !== '')) {
            throw OAuthServerException::accessDenied('Access token could not be verified');
        }

        if ($this->issuer !== null && ! $this->hasAccessTokenProfile($token->headers()->get('typ'), $claims)) {
            throw OAuthServerException::accessDenied('Access token could not be verified');
        }

        $validated = $this->validatorFor($token->headers()->get('kid'))->validateAuthorization($request);

        if ($this->issuer === null && $this->isMcpClientToken($validated->getAttribute('oauth_access_token_id'))) {
            throw OAuthServerException::accessDenied('Access token could not be verified');
        }

        return $validated->withAttribute(self::AUDIENCE_ATTRIBUTE, $audience);
    }

    /**
     * RFC 9068 §2.1 and §2.2; `typ` compares as a media type, so
     * case-insensitively (RFC 7515 §4.1.9). `aud` is checked per resource.
     */
    private function hasAccessTokenProfile(mixed $type, DataSet $claims): bool
    {
        return is_string($type) && in_array(strtolower($type), ['at+jwt', 'application/at+jwt'], true)
            && $claims->get('iss') === $this->issuer
            && $claims->get('exp') instanceof DateTimeImmutable
            && $claims->get('iat') instanceof DateTimeImmutable
            && self::isNonEmptyString($claims->get('sub'))
            && self::isNonEmptyString($claims->get('client_id'));
    }

    private function validatorFor(mixed $keyId): BearerTokenValidator
    {
        $validator = new BearerTokenValidator($this->repository);

        if ($this->publicKey !== null) {
            $validator->setPublicKey($this->publicKey);

            return $validator;
        }

        foreach ($this->keys->publicKeys() as $publicKey) {
            if ($keyId === ManagedSigningKeysData::jwk($publicKey)['kid']) {
                $validator->setPublicKey(new CryptKey($publicKey));

                return $validator;
            }
        }

        throw OAuthServerException::accessDenied('Access token could not be verified');
    }

    /** The token row names the client, whatever the JWT says. */
    private function isMcpClientToken(mixed $tokenId): bool
    {
        $clientId = Passport::token()->newQuery()->useWritePdo()->whereKey($tokenId)->value('client_id');

        return is_string($clientId) && OAuthClientMetadata::isRegisteredClient($clientId);
    }

    private static function isNonEmptyString(mixed $value): bool
    {
        return is_string($value) && $value !== '';
    }
}
