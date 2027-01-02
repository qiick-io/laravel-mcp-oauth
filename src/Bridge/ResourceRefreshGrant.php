<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use DateInterval;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Laravel\Passport\Passport;
use Laravel\Passport\Token;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use Psr\Http\Message\ServerRequestInterface;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\TokenResourceSelectionData;
use Qiick\McpOAuth\Internal\GrantBindingColumn;
use Qiick\McpOAuth\Internal\RefreshTokenPayloadData;
use Qiick\McpOAuth\Services\ResourceIndicatorsService;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * RFC 8707 refresh across audiences consented in one grant. League validates
 * the original refresh, then receives the single scope approved for this
 * resource. Its existing compare-and-set rotation remains in force, and runs in
 * one transaction: a refresh that fails halfway leaves the old pair usable, so
 * the client's retry is not taken for reuse (RFC 9700 §4.14.2).
 *
 * @internal
 */
final class ResourceRefreshGrant extends RefreshTokenGrant
{
    use ProtectsGrantKeysTrait {
        decrypt as private decryptRefreshToken;
    }

    /** The PSR request attribute that carries what was validated before the transaction. */
    private const string VALIDATED_ATTRIBUTE = 'mcp-oauth.validated-refresh';

    private readonly SensitiveParameterValue $config;

    public function __construct(
        private readonly FamilyRevokingRefreshTokenRepository $refreshTokens,
        #[SensitiveParameter] ConfigRepository $config,
        private readonly ResourceIndicatorsService $resourceIndicators,
    ) {
        parent::__construct($refreshTokens);
        $this->config = new SensitiveParameterValue($config);
    }

    /**
     * League validates, revokes the old pair and issues the new one in one call.
     * Validation runs first, on its own: it revokes the family of a reused token,
     * and that must commit although the request is refused.
     */
    public function respondToAccessTokenRequest(#[SensitiveParameter] ServerRequestInterface $request, #[SensitiveParameter] ResponseTypeInterface $responseType, DateInterval $accessTokenTTL): ResponseTypeInterface
    {
        $client = $this->validateClient($request);
        $oldRefreshToken = $this->validateOldRefreshToken($request, $client->getIdentifier());
        $validatedRequest = $request->withAttribute(self::VALIDATED_ATTRIBUTE, ['client' => $client, 'old_refresh_token' => $oldRefreshToken]);

        return $this->refreshTokens->rotate(
            fn (): ResponseTypeInterface => parent::respondToAccessTokenRequest($validatedRequest, $responseType, $accessTokenTTL),
        );
    }

    protected function validateClient(#[SensitiveParameter] ServerRequestInterface $request): ClientEntityInterface
    {
        /** @var array{client: ClientEntityInterface}|null $validated */
        $validated = $request->getAttribute(self::VALIDATED_ATTRIBUTE);

        return $validated['client'] ?? parent::validateClient($request);
    }

    /** Validate the payload before League reads its refresh-specific fields. */
    protected function decrypt(#[SensitiveParameter] string $encryptedData): string
    {
        $plaintext = $this->decryptRefreshToken($encryptedData);

        if (! RefreshTokenPayloadData::isValid(json_decode($plaintext, true))) {
            throw OAuthServerException::invalidRefreshToken();
        }

        return $plaintext;
    }

    /** @return array<string, mixed> League's decrypted and validated refresh credential */
    protected function validateOldRefreshToken(#[SensitiveParameter] ServerRequestInterface $request, string $clientId): array
    {
        /** @var array{old_refresh_token: array<string, mixed>}|null $validated */
        $validated = $request->getAttribute(self::VALIDATED_ATTRIBUTE);

        if ($validated !== null) {
            return $validated['old_refresh_token'];
        }

        $oldRefreshToken = parent::validateOldRefreshToken($request, $clientId);
        $currentRequest = request();
        $selection = TokenResourceSelectionData::from($currentRequest);

        if ($selection === null) {
            return $oldRefreshToken;
        }

        /** @var Token|null $accessToken */
        $accessToken = Passport::token()->newQuery()->useWritePdo()->find($oldRefreshToken['access_token_id']);
        /** @var ConfigRepository $config */
        $config = $this->config->getValue();
        $binding = $accessToken?->getAttribute(GrantBindingColumn::from($config));
        $userIdentifier = $oldRefreshToken['user_id'];
        $grant = is_string($binding) || is_int($binding) ? app(GrantStoreContract::class)->find((string) $binding) : null;

        if ($grant === null || $grant->isRevoked || $grant->clientId !== $clientId
            || (! is_int($userIdentifier) && ! is_string($userIdentifier)) || $grant->userIdentifier !== (string) $userIdentifier) {
            throw OAuthServerException::invalidRefreshToken('Token has been revoked');
        }

        if ($this->resourceIndicators->scopeInGrant($grant, $selection->identifier) !== $selection->scope) {
            throw new OAuthServerException('The resource was not approved.', 0, 'invalid_target');
        }

        $currentRequest->attributes->set(TokenResourceSelectionData::REQUEST_ATTRIBUTE, new TokenResourceSelectionData(
            $selection->identifier, $selection->scope, $grant->id,
        ));
        $oldRefreshToken['scopes'] = [$selection->scope];

        return $oldRefreshToken;
    }
}
