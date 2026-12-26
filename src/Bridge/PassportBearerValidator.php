<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use Illuminate\Database\QueryException;
use Laravel\Passport\Bridge\AccessTokenRepository;
use Laravel\Passport\Passport;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Exception;
use Lcobucci\JWT\Token\Parser;
use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;
use Qiick\McpOAuth\Data\ManagedSigningKeysData;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Services\ManagedSigningKeysService;
use SensitiveParameter;
use stdClass;

/**
 * Passport's Bearer verification, in two roles:
 *
 * - Passport's own resource server (`auth:api`, its middleware) refuses every
 *   token of a client the package registered, pre-RFC 9068 ones included,
 *   whether MCP OAuth is on or off: an MCP token is good for `/mcp` only.
 * - The MCP resource server (`/mcp`, revocation) reports whether the token
 *   has the RFC 9068 profile (§2: `typ` `at+jwt`, `iss`, `exp`, `iat`, `sub`,
 *   `client_id`, `scope`) and its audience list. AccessTokenAuthenticator
 *   requires both; revocation accepts a pre-upgrade token too.
 *
 * Both read the claims as JSON typed them and refuse, before League reads
 * them, a `jti` that is not a string or an `aud` that is not a string or a
 * list of strings. Signature, expiry and revocation stay League's, with the
 * managed key the `kid` names or with the configured public key.
 *
 * @internal
 */
final class PassportBearerValidator implements AuthorizationValidatorInterface
{
    /** The verified token's audience list. */
    public const string AUDIENCE_ATTRIBUTE = 'mcp_oauth_audience';

    /** Whether the verified token has the RFC 9068 profile. */
    public const string PROFILE_ATTRIBUTE = 'mcp_oauth_profile';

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

        // The parser decodes JSON objects to arrays and numeric strings to
        // dates; the profile needs the types the issuer wrote.
        $claims = get_object_vars(self::payloadOf($token->toString()));
        $audience = self::audienceOf($claims['aud'] ?? null);

        // League passes `jti` to a string parameter and reads `aud[0]`.
        if ($audience === null || ! self::isNonEmptyString($claims['jti'] ?? null)) {
            throw OAuthServerException::accessDenied('Access token could not be verified');
        }

        $validated = $this->validatorFor($token->headers()->get('kid'))->validateAuthorization($request);

        if ($this->issuer === null && $this->isMcpClientToken($validated->getAttribute('oauth_access_token_id'))) {
            throw OAuthServerException::accessDenied('Access token could not be verified');
        }

        return $validated
            ->withAttribute(self::AUDIENCE_ATTRIBUTE, $audience)
            ->withAttribute(self::PROFILE_ATTRIBUTE, $this->issuer !== null && $this->hasAccessTokenProfile($token->headers()->get('typ'), $claims));
    }

    /**
     * RFC 9068 §2.1 and §2.2; `typ` compares as a media type, so
     * case-insensitively (RFC 7515 §4.1.9). `aud` is checked per resource.
     *
     * @param  array<mixed>  $claims
     */
    private function hasAccessTokenProfile(mixed $type, array $claims): bool
    {
        return is_string($type) && in_array(strtolower($type), ['at+jwt', 'application/at+jwt'], true)
            && ($claims['iss'] ?? null) === $this->issuer
            && self::isNumericDate($claims['exp'] ?? null)
            && self::isNumericDate($claims['iat'] ?? null)
            && self::isNonEmptyString($claims['sub'] ?? null)
            && self::isNonEmptyString($claims['client_id'] ?? null)
            && self::isNonEmptyString($claims['scope'] ?? null);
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
    /**
     * The real lookups on every request, never a cached schema check: the
     * database resolves the tables as the models do (PostgreSQL search_path).
     * The token row is required, so any failure there fails the request. Only
     * the package's own metadata table may be missing (a host that never
     * installed it has no MCP tokens); a savepoint, when the host has a
     * transaction open, keeps that transaction usable.
     */
    private function isMcpClientToken(mixed $tokenId): bool
    {
        $clientId = Passport::token()->newQuery()->useWritePdo()->whereKey($tokenId)->value('client_id');

        if (! is_string($clientId)) {
            return false;
        }

        try {
            return OAuthClientMetadata::query()->withSavepointIfNeeded(static fn (): bool => OAuthClientMetadata::isRegisteredClient($clientId));
        } catch (QueryException $exception) {
            if (self::isMissingTable($exception->errorInfo)) {
                return false;
            }

            throw $exception;
        }
    }

    /**
     * The driver's own error for a query that reads one table: SQLSTATE 42P01
     * (PostgreSQL) or 42S02 (MySQL, MariaDB). SQLite reports every error as
     * HY000, so its driver message, never Laravel's formatted one with the
     * SQL and bindings, names the condition.
     *
     * @param  array<mixed>|null  $errorInfo
     */
    private static function isMissingTable(?array $errorInfo): bool
    {
        $sqlState = $errorInfo[0] ?? null;
        $driverMessage = $errorInfo[2] ?? null;

        return in_array($sqlState, ['42P01', '42S02'], true)
            || ($sqlState === 'HY000' && is_string($driverMessage) && str_starts_with($driverMessage, 'no such table: '));
    }

    /** The claims the parser accepted; a JSON array instead of an object has none. */
    private static function payloadOf(#[SensitiveParameter] string $jwt): stdClass
    {
        $payload = json_decode((new JoseEncoder)->base64UrlDecode(explode('.', $jwt)[1]), flags: JSON_THROW_ON_ERROR);

        return $payload instanceof stdClass ? $payload : new stdClass;
    }

    /**
     * A string or a non-empty JSON array of strings (RFC 7519 §4.1.3), as a list.
     *
     * @return non-empty-list<non-empty-string>|null
     */
    private static function audienceOf(mixed $audience): ?array
    {
        $audience = is_string($audience) ? [$audience] : $audience;

        if (! is_array($audience) || $audience === []) {
            return null;
        }

        foreach ($audience as $value) {
            if (! self::isNonEmptyString($value)) {
                return null;
            }
        }

        /** @var non-empty-list<non-empty-string> $audience a JSON array decodes to a list */
        return $audience;
    }

    /** A JSON number (RFC 7519 §2 NumericDate), never a numeric string. */
    private static function isNumericDate(mixed $value): bool
    {
        return is_int($value) || is_float($value);
    }

    private static function isNonEmptyString(mixed $value): bool
    {
        return is_string($value) && $value !== '';
    }
}
