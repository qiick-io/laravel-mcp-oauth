<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Http\Request;
use Laravel\Passport\Bridge\Client as BridgeClient;
use Laravel\Passport\Bridge\Scope as BridgeScope;
use Laravel\Passport\Bridge\User as BridgeUser;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use Qiick\McpOAuth\Data\GrantInstallationData;
use Qiick\McpOAuth\Data\PendingAuthorizationRequestData;
use Qiick\McpOAuth\Exceptions\ClientMetadataUnavailableException;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\RedirectUriGuard;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;

/**
 * The authorization request the consent page was rendered for. Passport
 * leaves `authToken` and the serialized `authRequest` in the session; the
 * consent page moves `authRequest`, with the record of what it showed, to
 * the application cache under a hash of `authToken` ({@see self::remember()}).
 * The session keeps only the token, so a cookie session stays far below the
 * 4,096-byte browser cookie limit (RFC 6265 §6.1) that the serialized request
 * alone exceeds; a dropped cookie silently lost the pending request.
 *
 * Approve and deny accept it only when the posted `auth_token` matches the
 * session one and the page's record, the request belongs to the signed-in user, and its client is
 * still active and unblocked. Anything else is a 403 that never redirects,
 * so a stale or forged form cannot send the browser to the client.
 *
 * @internal
 */
final class PendingAuthorizationRequestService
{
    private const string DECIDED_ATTRIBUTE = 'mcpOAuthConsentDecided';

    public function __construct(
        private readonly CacheRepository $cache,
        private readonly RedirectUriGuard $redirectUriGuard,
        private readonly ClientMetadataRegistryService $metadataClients,
        private readonly ResourceIndicatorsService $resourceIndicators,
    ) {}

    /**
     * Called while the consent page renders, after Passport stored the request.
     *
     * @param  array{authToken: string, consentVersion: ?string, locale: string, resource: string, requestedProductScopes: list<string>, resourceScopes?: array<string, string>, installation?: array{installId: string, keyThumbprint: string}}  $renderedConsent
     */
    public function remember(Request $request, array $renderedConsent): void
    {
        $this->cache->put(self::pendingKey($renderedConsent['authToken']), [
            'authRequest' => $request->session()->pull('authRequest'),
            'renderedConsent' => $renderedConsent,
        ], now()->addMinutes(config()->integer('session.lifetime')));
    }

    /** The cache key of the pending request a consent page with this `authToken` was rendered for. */
    public static function pendingKey(string $authToken): string
    {
        return 'mcp-oauth:v1:pending-authorization:'.hash('sha256', $authToken);
    }

    /**
     * Reads the pending request without consuming it, so a validation error
     * lets the user correct the form and post again.
     *
     * @throws AccessDeniedHttpException
     */
    public function peek(Request $request, bool $isPreview = false): PendingAuthorizationRequestData
    {
        $session = $request->session();
        $sessionAuthToken = $session->get('authToken');
        $postedAuthToken = $isPreview ? $sessionAuthToken : $request->input('auth_token');

        if (! is_string($sessionAuthToken) || ! is_string($postedAuthToken) || ! hash_equals($sessionAuthToken, $postedAuthToken)) {
            $this->refuse($request);
        }

        $pending = $this->cache->get(self::pendingKey($sessionAuthToken));
        $renderedConsent = is_array($pending) ? ($pending['renderedConsent'] ?? null) : null;

        if (! is_array($renderedConsent) || ($renderedConsent['authToken'] ?? null) !== $sessionAuthToken
            || ! isset($renderedConsent['requestedProductScopes'])) {
            $this->refuse($request);
        }

        $serializedAuthorizationRequest = $pending['authRequest'] ?? null;
        $authorizationRequest = is_string($serializedAuthorizationRequest)
            ? unserialize($serializedAuthorizationRequest, ['allowed_classes' => [
                AuthorizationRequest::class,
                BridgeClient::class,
                BridgeScope::class,
                BridgeUser::class,
            ]])
            : null;

        if (! $authorizationRequest instanceof AuthorizationRequestInterface) {
            $this->refuse($request);
        }

        $guard = config('passport.guard');
        $signedInUser = $request->user(is_string($guard) && $guard !== '' ? $guard : null);
        $pendingUser = $authorizationRequest->getUser();

        if ($signedInUser === null || $pendingUser === null || $pendingUser->getIdentifier() !== PassportUserIdentifier::of($signedInUser)) {
            $this->refuse($request);
        }

        // Re-read so a revoke, host block or CIMD change takes effect before a redirect.
        $pendingClient = $authorizationRequest->getClient();
        $client = Passport::client()->newQuery()
            ->whereKey($pendingClient->getIdentifier())
            ->where('revoked', false)
            ->first();

        if (! $client instanceof Client || $this->redirectUriGuard->clientHasBlockedRedirectHost($client)) {
            $this->refuse($request);
        }

        $metadataUrl = OAuthClientMetadata::query()->where('client_id', $pendingClient->getIdentifier())->value('metadata_document_url');

        if (is_string($metadataUrl)) {
            try {
                $client = $this->metadataClients->resolve($metadataUrl);
            } catch (ClientMetadataUnavailableException) {
                throw new ServiceUnavailableHttpException(message: 'Client metadata is temporarily unavailable.');
            }

            if ($client === null || $client->getKey() !== $pendingClient->getIdentifier()
                || $client->getAttribute('name') !== $pendingClient->getName()
                || $client->getAttribute('redirect_uris') !== $pendingClient->getRedirectUri()) {
                $this->refuse($request);
            }
        }

        /** @var array{authToken: string, consentVersion: ?string, locale: string, resource: string, requestedProductScopes: list<string>, resourceScopes?: array<string, string>, installation?: array{installId: string, keyThumbprint: string}} $renderedConsent written by ConsentPageService::render() */
        $resourceScopes = $renderedConsent['resourceScopes'] ?? [];
        $installation = $renderedConsent['installation'] ?? null;

        if (($installation !== null) !== OAuthClientMetadata::isPerInstallClient($pendingClient->getIdentifier())) {
            $this->refuse($request);
        }

        if ($resourceScopes !== [] && $this->resourceIndicators->resolve(
            array_keys($resourceScopes), $authorizationRequest->getClient()->getIdentifier(),
        ) !== $resourceScopes) {
            $this->refuse($request);
        }

        return new PendingAuthorizationRequestData(
            $authorizationRequest,
            $client,
            $signedInUser,
            renderedConsentVersion: $renderedConsent['consentVersion'],
            renderedLocale: $renderedConsent['locale'],
            renderedResource: $renderedConsent['resource'],
            resourceScopes: $resourceScopes,
            installation: $installation === null ? null : new GrantInstallationData($installation['installId'], $installation['keyThumbprint']),
            requestedProductScopes: $renderedConsent['requestedProductScopes'],
        );
    }

    /**
     * {@see self::peek()} plus an atomic claim on the pending request, so one
     * consent page yields one decision. The session cannot do this alone:
     * Approve and Deny do not lock it, so two parallel posts both read the
     * pending request before either saves the session. The loser gets the
     * same 403 as a replay. A claim lasts the session's idle lifetime, so a
     * stale session written back by a parallel request cannot be replayed.
     *
     * @throws AccessDeniedHttpException
     */
    public function claim(Request $request): PendingAuthorizationRequestData
    {
        $pendingAuthorizationRequest = $this->peek($request);

        if (! $this->cache->add(self::claimKey($request), true, now()->addMinutes(config()->integer('session.lifetime')))) {
            $this->refuse($request);
        }

        return $pendingAuthorizationRequest;
    }

    /**
     * Gives the claim back after a failure that left nothing recorded, so the
     * user can correct the form and post again.
     */
    public function release(Request $request): void
    {
        if ($request->attributes->get(self::DECIDED_ATTRIBUTE) === true) {
            return;
        }

        $this->cache->forget(self::claimKey($request));
    }

    /**
     * Called once the decision has committed: the pending request is used up,
     * and a later failure (a throwing event listener) no longer releases the
     * claim, so the form cannot record a second decision.
     */
    public function consume(Request $request): void
    {
        $request->attributes->set(self::DECIDED_ATTRIBUTE, true);
        $this->forget($request);
    }

    /**
     * Consumes the pending request once the decision is recorded, so the same
     * form cannot be replayed.
     */
    public function forget(Request $request): void
    {
        $authToken = $request->session()->pull('authToken');

        if (is_string($authToken)) {
            $this->cache->forget(self::pendingKey($authToken));
        }

        $request->session()->forget('authRequest');
    }

    /** The posted `auth_token`, which peek() matched with the session's. */
    private static function claimKey(Request $request): string
    {
        return 'mcp-oauth:consent-claim:'.hash('sha256', $request->string('auth_token')->value());
    }

    /**
     * @throws AccessDeniedHttpException
     */
    /** Reject the pending request and discard its form so it cannot be submitted again. */
    public function refuse(Request $request): never
    {
        $this->forget($request);

        throw new AccessDeniedHttpException('There is no pending authorization request for this user.');
    }
}
