<?php

declare(strict_types=1);

namespace Qiick\McpOAuth;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Http\Request;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Laravel\Passport\Token;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Exception;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\Validation\RequiredConstraintsViolated;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\ResourceServer;
use Qiick\McpOAuth\Actions\RevokeConnectedAppAction;
use Qiick\McpOAuth\Bridge\McpOAuthAccessToken;
use Qiick\McpOAuth\Contracts\GrantAuthorizerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\AuthorizationDecisionData;
use Qiick\McpOAuth\Data\GrantOperationData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Data\ProtectedResourceDefinitionData;
use Qiick\McpOAuth\Internal\GrantBindingColumn;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\InstallationGrantLifetimeService;
use Symfony\Bridge\PsrHttpMessage\Factory\PsrHttpFactory;

/**
 * The use-time checks on an OAuth access token at a protected resource, in
 * order, with nothing cached, so a revocation takes effect on the next call:
 *
 * 1. signature, expiry and token row (Passport's ResourceServer);
 * 2. the RFC 9068 §4 profile: `typ` `at+jwt`, `iss` this issuer, and `aud`
 *    containing the requested resource;
 * 3. the row exists and its audience is the requested resource (RFC 8707);
 * 4. the client exists, is not revoked (a fresh query) and was registered by
 *    the package. A CIMD client also needs its feature on and its last
 *    validation must not have failed on trust or document policy;
 * 5. none of the client's redirect hosts is blocked;
 * 6. the client and user have an active grant, and the token is bound to it;
 * 7. the scope is the one approved for that audience;
 * 8. the product's GrantAuthorizerContract allows.
 *
 * A refusal is `invalid_token` with one of three descriptions: expired,
 * revoked (the token, its client or its grant) or not valid; or the product's
 * own decision from step 8.
 *
 * @api
 */
final class AccessTokenAuthenticator
{
    private const string EXPIRED = 'The access token expired.';

    private const string REVOKED = 'The access token was revoked.';

    private const string NOT_VALID = 'The access token is not valid.';

    /** RFC 9068 §4: `at+jwt`, or the same media type written in full. */
    private const array ACCESS_TOKEN_TYPES = [McpOAuthAccessToken::TYPE, 'application/'.McpOAuthAccessToken::TYPE];

    public function __construct(
        private readonly ResourceServer $resourceServer,
        private readonly McpOAuthServer $mcpOAuthServer,
        private readonly RedirectUriGuard $redirectUriGuard,
        private readonly GrantStoreContract $grantStore,
        private readonly GrantAuthorizerContract $grantAuthorizer,
        private readonly ConfigRepository $config,
        private readonly GrantBindingsService $grantBindings,
    ) {}

    /**
     * Checks the Bearer of `$request` itself, converted the way Passport's
     * TokenGuard converts it, never the container's current request: a
     * product calling this with a request of its own gets that request's
     * token checked. Omit the resource identifier to check the MCP endpoint.
     * Pass the product-selected operation when authorizing a protected action.
     */
    public function authenticate(Request $request, ?string $resource = null, ?string $operation = null): GrantRecordData|AuthorizationDecisionData
    {
        if (! $this->mcpOAuthServer->isEnabled()) {
            return AuthorizationDecisionData::invalidToken(self::NOT_VALID);
        }

        $mcpResource = $this->mcpOAuthServer->resourceIdentifier();
        $resource ??= $mcpResource;
        $definition = $this->mcpOAuthServer->registeredResources()[$resource] ?? null;

        if ($resource !== $mcpResource && $definition === null) {
            return AuthorizationDecisionData::invalidToken(self::NOT_VALID);
        }

        try {
            $validatedRequest = $this->resourceServer->validateAuthenticatedRequest(
                (new PsrHttpFactory)->createRequest($request),
            );
        } catch (OAuthServerException $exception) {
            return AuthorizationDecisionData::invalidToken(self::descriptionOf($exception));
        }

        if (! $this->hasAccessTokenProfile($request, $validatedRequest->getAttribute('oauth_access_token_id'), $resource)) {
            return AuthorizationDecisionData::invalidToken(self::NOT_VALID);
        }

        // The row for this resource only (RFC 8707). Missing also when the row
        // was purged right after the check above.
        /** @var Token|null $accessToken */
        $accessToken = Passport::token()->newQuery()
            ->useWritePdo()
            ->whereKey($validatedRequest->getAttribute('oauth_access_token_id'))
            ->where('audience', $resource)
            ->first();

        if ($accessToken === null || $accessToken->getAttribute('audience') !== $resource) {
            return AuthorizationDecisionData::invalidToken(self::NOT_VALID);
        }

        if ($accessToken->getAttribute('revoked') === true) {
            return AuthorizationDecisionData::invalidToken(self::REVOKED);
        }

        /** @var Client|null $client */
        $client = Passport::client()->newQuery()
            ->useWritePdo()
            ->whereKey($accessToken->getAttribute('client_id'))
            ->where('revoked', false)
            ->first();

        if ($client === null
            || ! $this->hasUsableClientMetadata($client, $definition)
            || $this->redirectUriGuard->clientHasBlockedRedirectHost($client)) {
            return AuthorizationDecisionData::invalidToken(self::REVOKED);
        }

        /** @var array{client_id: string, user_id: int|string} $owner Passport writes both on every token */
        $owner = $accessToken->only(['client_id', 'user_id']);
        $grant = $this->grantFor($accessToken, $owner['client_id'], (string) $owner['user_id']);

        if ($grant === null) {
            return AuthorizationDecisionData::invalidToken(self::NOT_VALID);
        }

        if ($grant->isRevoked) {
            return AuthorizationDecisionData::invalidToken(self::REVOKED);
        }

        // The JWT `scopes` claim: league always writes a list, but a token
        // signed with the server key may carry none, or null.
        $scopes = $validatedRequest->getAttribute('oauth_scopes');

        $scope = $definition->scope ?? McpOAuthServer::WIRE_SCOPE;
        $isLegacyGrant = $grant->resourceScopes === [] && $definition === null;
        $hasApprovedScope = $isLegacyGrant
            ? self::carriesOnlyTheWireScope($scopes)
            : $scopes === [$scope] && ($grant->resourceScopes[$resource] ?? null) === $scope;

        if (! $this->isBoundTo($accessToken, $grant) || ! $hasApprovedScope) {
            return AuthorizationDecisionData::invalidToken(self::NOT_VALID);
        }

        if (InstallationGrantLifetimeService::hasExpired($grant, $this->config)) {
            app(RevokeConnectedAppAction::class)->expire($grant);

            return AuthorizationDecisionData::invalidToken(self::REVOKED);
        }

        $binding = $this->grantBindings->activeFor($grant);

        if ($binding === null) {
            return AuthorizationDecisionData::invalidToken(self::REVOKED);
        }

        $grant = $grant->withBinding($binding);
        $decision = $this->grantAuthorizer->authorize($request, $grant, new GrantOperationData($resource, $scope, $operation));

        return $decision->isAllowed ? $grant : $decision;
    }

    /**
     * RFC 9068 §4 on the token League just verified: the same `jti`, so the
     * Bearer read here is the one whose signature and expiry were checked.
     * The media type in `typ` is case-insensitive (RFC 7515 §4.1.9).
     */
    private function hasAccessTokenProfile(Request $request, mixed $tokenId, string $resource): bool
    {
        $bearer = (string) $request->bearerToken();
        $issuer = $this->mcpOAuthServer->issuer();

        if ($bearer === '' || $issuer === '' || $resource === '') {
            return false;
        }

        try {
            $token = (new Parser(new JoseEncoder))->parse($bearer);
        } catch (Exception) {
            return false;
        }

        $type = $token->headers()->get('typ');

        return is_string($tokenId) && $tokenId !== '' && $token->isIdentifiedBy($tokenId)
            && is_string($type) && in_array(strtolower($type), self::ACCESS_TOKEN_TYPES, true)
            && $token->hasBeenIssuedBy($issuer)
            && $token->isPermittedFor($resource);
    }

    private function hasUsableClientMetadata(Client $client, ?ProtectedResourceDefinitionData $resource): bool
    {
        $metadata = OAuthClientMetadata::query()->useWritePdo()->where('client_id', $client->getKey())->first();

        if ($metadata === null || ($resource !== null && ! in_array($metadata->getAttribute('registration_source'), $resource->allowedClientClasses, true))) {
            return false;
        }

        $metadataUrl = $metadata->getAttribute('metadata_document_url');

        if (! is_string($metadataUrl)) {
            return $metadataUrl === null;
        }

        $companion = $this->mcpOAuthServer->companionClientFor($metadataUrl);

        if ($companion !== null || $metadata->getAttribute('registration_source') === 'companion') {
            return $companion !== null
                && $metadata->getAttribute('registration_source') === 'companion'
                && $this->mcpOAuthServer->isCompanionClientEnabled()
                && $client->getAttribute('redirect_uris') === $companion->redirectUris;
        }

        return $this->mcpOAuthServer->supportsClientIdMetadataDocuments() && $metadata->getAttribute('metadata_document_status') !== 'invalid';
    }

    private function grantFor(Token $accessToken, string $clientId, string $userIdentifier): ?GrantRecordData
    {
        $binding = $accessToken->getAttribute(GrantBindingColumn::from($this->config));
        $grant = is_string($binding) || is_int($binding) ? $this->grantStore->find((string) $binding) : null;

        return $grant !== null && $grant->clientId === $clientId && $grant->userIdentifier === $userIdentifier
            ? $grant
            : null;
    }

    /**
     * The database compares the binding, whatever type the product's key has.
     */
    private function isBoundTo(Token $accessToken, GrantRecordData $grant): bool
    {
        return Passport::token()->newQuery()->useWritePdo()
            ->whereKey($accessToken->getKey())
            ->where(GrantBindingColumn::from($this->config), $this->grantStore->bindingKey($grant))
            ->exists();
    }

    /**
     * At least one scope, and every one exactly `mcp:use`. Compared strictly,
     * so a claim holding something other than strings is refused, not cast.
     */
    private static function carriesOnlyTheWireScope(mixed $scopes): bool
    {
        if (! is_array($scopes) || $scopes === []) {
            return false;
        }

        foreach ($scopes as $scope) {
            if ($scope !== McpOAuthServer::WIRE_SCOPE) {
                return false;
            }
        }

        return true;
    }

    /**
     * League's hints: a revoked or purged row is "has been revoked"; an
     * expired token fails the time constraint among the JWT checks.
     */
    private static function descriptionOf(OAuthServerException $exception): string
    {
        if ($exception->getHint() === 'Access token has been revoked') {
            return self::REVOKED;
        }

        $violations = $exception->getPrevious() instanceof RequiredConstraintsViolated
            ? $exception->getPrevious()->violations()
            : [];

        foreach ($violations as $violation) {
            if (str_contains($violation->getMessage(), 'expired')) {
                return self::EXPIRED;
            }
        }

        return self::NOT_VALID;
    }
}
