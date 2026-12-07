<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use Laravel\Passport\Bridge\AccessTokenRepository;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Exception;
use Lcobucci\JWT\Token\Parser;
use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\AuthorizationValidators\BearerTokenValidator;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;
use Qiick\McpOAuth\Data\ManagedSigningKeysData;
use Qiick\McpOAuth\Services\ManagedSigningKeysService;

/**
 * Selects a local verification key, then leaves signature, expiry, and revocation to League.
 *
 * @internal
 */
final class ManagedPassportBearerValidator implements AuthorizationValidatorInterface
{
    public function __construct(
        private readonly AccessTokenRepository $repository,
        private readonly ManagedSigningKeysService $keys,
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

        $identifier = $token->headers()->get('kid', null);

        foreach ($this->keys->publicKeys() as $publicKey) {
            if ($identifier === ManagedSigningKeysData::jwk($publicKey)['kid']) {
                $validator = new BearerTokenValidator($this->repository);
                $validator->setPublicKey(new CryptKey($publicKey));

                return $validator->validateAuthorization($request);
            }
        }

        throw OAuthServerException::accessDenied('Access token could not be verified');
    }
}
