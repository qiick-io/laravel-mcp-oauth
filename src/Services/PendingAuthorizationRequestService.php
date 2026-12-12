<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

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
 * The authorization request the consent page was rendered for, as Passport
 * left it in the session (`authToken`, `authRequest`)
 *.
 *
 * The consent page also stores what it showed under
 * {@see self::RENDERED_CONSENT_SESSION_KEY}, tied to the same `authToken`.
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
    public const RENDERED_CONSENT_SESSION_KEY = 'mcpOAuthRenderedConsent';

    public function __construct(
        private readonly RedirectUriGuard $redirectUriGuard,
        private readonly ClientMetadataRegistryService $metadataClients,
        private readonly ResourceIndicatorsService $resourceIndicators,
    ) {}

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

        $renderedConsent = $session->get(self::RENDERED_CONSENT_SESSION_KEY);

        if (! is_array($renderedConsent) || ($renderedConsent['authToken'] ?? null) !== $sessionAuthToken
            || ! isset($renderedConsent['requestedProductScopes'])) {
            $this->refuse($request);
        }

        $serializedAuthorizationRequest = $session->get('authRequest');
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
     * Consumes the pending request once the decision is recorded, so the same
     * form cannot be replayed.
     */
    public function forget(Request $request): void
    {
        $request->session()->forget(['authToken', 'authRequest', self::RENDERED_CONSENT_SESSION_KEY]);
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
