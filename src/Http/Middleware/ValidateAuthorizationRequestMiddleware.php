<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Http\Middleware;

use Closure;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\ClientThrottleKey;
use Qiick\McpOAuth\Data\ClientInfoData;
use Qiick\McpOAuth\Data\GrantInstallationData;
use Qiick\McpOAuth\Exceptions\ClientMetadataUnavailableException;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\RedirectUriGuard;
use Qiick\McpOAuth\Services\ClientMetadataRegistryService;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\PendingAuthorizationRequestService;
use Qiick\McpOAuth\Services\ResourceIndicatorsService;
use SensitiveParameter;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

/**
 * What `GET oauth/authorize` requires before Passport and league see the
 * request:
 *
 * - `response_type=code`, a `code_challenge` and `code_challenge_method=S256`
 *   (OAuth 2.1; `plain` and missing PKCE are refused even for confidential
 *   clients, which league would let through); the challenge format
 *   (RFC 7636 §4.2) is league's check;
 * - the RFC 8707 `resource` names this server's MCP endpoint;
 * - the client is registered by the package through DCR or CIMD, is active
 *   and has no blocked redirect host. Passport only receives its internal UUID;
 * - `redirect_uri` matches one registered URI under
 *   {@see RedirectUriGuard::hasRegisteredRedirectUri()}, or is omitted while
 *   the client has exactly one;
 * - `prompt=none` comes from a client the signed-in user has approved.
 *
 * Refusals are local JSON responses, or the product's error page for a
 * browser: the redirect URI is not trusted yet, and RFC 6749 §4.1.2.1 forbids redirecting to an unvalidated
 * one. Product scopes go to consent, while Passport receives the wire
 * scopes for the selected audiences (RFC 6749 §3.3 and RFC 8707 §2.1).
 *
 * @internal
 */
final class ValidateAuthorizationRequestMiddleware
{
    public function __construct(
        private readonly McpOAuthServer $mcpOAuthServer,
        private readonly RedirectUriGuard $redirectUriGuard,
        private readonly ClientMetadataRegistryService $metadataClients,
        private readonly ResourceIndicatorsService $resourceIndicators,
    ) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(#[SensitiveParameter] Request $request, Closure $next): Response
    {
        $refusal = $this->refusalFor($request);

        if ($refusal !== null) {
            return self::forBrowser($request, $refusal);
        }

        /** @var array<string, string>|null $resourceScopes set by registeredResourceRefusal for the additional resources */
        $resourceScopes = $request->attributes->get(ResourceIndicatorsService::REQUEST_ATTRIBUTE);
        $query = $request->server->get('QUERY_STRING');
        $requestedScopes = $this->resourceIndicators->parse(
            is_string($query) ? $query : '',
            $request->query->all()['scope'] ?? null,
            'scope',
        );

        if ($requestedScopes === null || count($requestedScopes) > 1) {
            return self::forBrowser($request, self::oauthError('invalid_scope', 'Send a single space-delimited scope parameter.'));
        }

        $requestedScopes = explode(' ', $requestedScopes[0] ?? '');
        $wireScopes = array_keys($this->mcpOAuthServer->scopeDescriptions());
        $requestedWireScopes = array_intersect($requestedScopes, $wireScopes);

        if (array_diff($requestedWireScopes, $resourceScopes ?? [McpOAuthServer::WIRE_SCOPE]) !== []) {
            return self::forBrowser($request, self::oauthError('invalid_scope', 'A requested scope is outside the selected resources.'));
        }

        $request->attributes->set(
            ClientInfoData::REQUESTED_PRODUCT_SCOPES_ATTRIBUTE,
            array_values(array_unique(array_diff($requestedScopes, $wireScopes, ['']))),
        );

        if ($resourceScopes !== null) {
            $request->query->set('scope', implode(' ', $resourceScopes));
        } else {
            $request->query->remove('scope');
        }

        $this->dropPromptLogin($request);
        $response = $next($request);

        if ($resourceScopes !== null && $response->isRedirect() && $request->hasSession()) {
            $this->preserveResourceIndicatorsForLogin($request);
        }

        return $response;
    }

    /**
     * Laravel stores the normalized URL on its login redirect. Symfony's
     * normalization collapses repeated RFC 8707 resource indicators.
     */
    private function preserveResourceIndicatorsForLogin(Request $request): void
    {
        $query = $request->server->get('QUERY_STRING');
        $session = $request->session();

        if (is_string($query) && $session->get('url.intended') === $request->fullUrl()) {
            $session->put('url.intended', $this->mcpOAuthServer->issuer().'/oauth/authorize?'.$query);
        }
    }

    /**
     * Passport answers `prompt=login` by signing the user out with a GET, and
     * anyone can register a client, so the link would be a logout CSRF. MCP
     * clients have no use for it; `none` and `consent` keep working.
     */
    private function dropPromptLogin(Request $request): void
    {
        if (! is_string($request->query('prompt'))) {
            return;
        }

        $request->query->set('prompt', implode(' ', array_diff(self::promptValues($request), ['login'])));
    }

    /** @return list<string> */
    private static function promptValues(Request $request): array
    {
        $prompt = $request->query('prompt');

        return array_map(trim(...), explode(' ', is_string($prompt) ? $prompt : ''));
    }

    private function refusalFor(Request $request): ?JsonResponse
    {
        if (is_array($request->query->all()['prompt'] ?? null)) {
            return self::oauthError('invalid_request', 'Send a single space-delimited prompt parameter.');
        }

        if ($request->query('response_type') !== 'code') {
            return self::oauthError('unsupported_response_type', 'Only response_type=code is supported.');
        }

        $codeChallenge = $request->query('code_challenge');

        // ConvertEmptyStringsToNull turns `code_challenge=` into null.
        if ($request->query('code_challenge_method') !== 'S256' || ! is_string($codeChallenge)) {
            return self::oauthError('invalid_request', 'PKCE with code_challenge_method S256 is required.');
        }

        $hasAdditionalResources = $this->mcpOAuthServer->registeredResources() !== [];

        if (! $hasAdditionalResources && ! $this->mcpOAuthServer->acceptsResource($request->query->all()['resource'] ?? null)) {
            return self::oauthError('invalid_target', 'The resource parameter is required and must name this MCP endpoint.');
        }

        $clientId = $request->query('client_id');

        if (! is_string($clientId)) {
            return self::oauthError('invalid_client', 'The client is unknown, revoked or blocked on this server.');
        }

        $isUuid = Str::isUuid($clientId);

        try {
            $client = $isUuid ? $this->activeClient($clientId) : $this->metadataClients->resolve($clientId, canRegister: true, registrationAddress: ClientThrottleKey::fromRequest($request));
        } catch (TooManyRequestsHttpException $rateLimit) {
            return self::oauthError('temporarily_unavailable', 'Too many requests. Try again later.', Response::HTTP_TOO_MANY_REQUESTS)
                ->withHeaders($rateLimit->getHeaders());
        } catch (ClientMetadataUnavailableException) {
            return self::oauthError('temporarily_unavailable', 'Client metadata is temporarily unavailable.', 503);
        }

        $resolvedClientId = $client?->getKey();

        if ($client === null || ! is_string($resolvedClientId)
            || $this->redirectUriGuard->clientHasBlockedRedirectHost($client)) {
            return self::oauthError('invalid_client', 'The client is unknown, revoked or blocked on this server.');
        }

        if (! $this->isRegisteredRedirectUri($client, $request->query('redirect_uri'))) {
            return self::oauthError('invalid_request', 'The redirect_uri is not registered for this client.');
        }

        $installationRefusal = $this->installationRefusal($request, $resolvedClientId);

        if ($installationRefusal !== null) {
            return $installationRefusal;
        }

        // RFC 9700 §4.11.2: anyone can register a client, so a silent request
        // may only send the browser to a client this user already trusts.
        if (in_array('none', self::promptValues($request), true) && ! $this->hasUserApproved($request, $resolvedClientId)) {
            return self::oauthError('interaction_required', 'Start the authorization without prompt=none.');
        }

        if (! $isUuid) {
            $request->query->set('client_id', $resolvedClientId);
        }

        if ($hasAdditionalResources) {
            return $this->registeredResourceRefusal($request, $resolvedClientId);
        }

        return null;
    }

    private function hasUserApproved(Request $request, string $clientId): bool
    {
        $user = PendingAuthorizationRequestService::signedInUser($request);

        return $user !== null && GrantBindingsService::query()
            ->where('client_id', $clientId)
            ->where('user_identifier', PassportUserIdentifier::of($user))
            ->whereNull('revoked_at')
            ->where(static fn (Builder $window): Builder => $window->whereNull('expires_at')->orWhere('expires_at', '>', Date::now('UTC')))
            ->exists();
    }

    private function installationRefusal(Request $request, string $clientId): ?JsonResponse
    {
        $wireQuery = $request->server->get('QUERY_STRING');
        $wireQuery = is_string($wireQuery) ? $wireQuery : '';
        $parameters = $request->query->all();
        $installIds = $this->resourceIndicators->parse($wireQuery, $parameters['install_id'] ?? null, 'install_id');
        $keyThumbprints = $this->resourceIndicators->parse($wireQuery, $parameters['companion_jkt'] ?? null, 'companion_jkt');

        if (! OAuthClientMetadata::isPerInstallClient($clientId)) {
            return $installIds === [] && $keyThumbprints === []
                ? null
                : self::oauthError('invalid_request', 'This client does not accept installation parameters.');
        }

        $installId = $installIds[0] ?? '';
        $keyThumbprint = $keyThumbprints[0] ?? '';

        if ($installIds === null || count($installIds) !== 1 || ! Str::isUuid($installId, 4)
            || $keyThumbprints === null || count($keyThumbprints) !== 1 || preg_match('/\A[A-Za-z0-9_-]{43}\z/', $keyThumbprint) !== 1) {
            return self::oauthError('invalid_request', 'A random UUIDv4 installation id and SHA-256 key thumbprint are required.');
        }

        $request->attributes->set(GrantInstallationData::REQUEST_ATTRIBUTE, new GrantInstallationData(strtolower($installId), 'sha256:'.$keyThumbprint));

        return null;
    }

    private function registeredResourceRefusal(Request $request, string $clientId): ?JsonResponse
    {
        $query = $request->server->get('QUERY_STRING');
        $query = is_string($query) ? $query : '';
        $queryParameters = $request->query->all();
        $indicators = $this->resourceIndicators->parse(
            $query,
            $queryParameters['resource'] ?? null,
            'resource',
        );
        $resourceScopes = $this->resourceIndicators->resolve($indicators ?? [], $clientId);

        if ($resourceScopes === []) {
            return self::oauthError('invalid_target', 'Each resource must be known, unique and available to this client.');
        }

        if ($resourceScopes !== [$this->mcpOAuthServer->resourceIdentifier() => McpOAuthServer::WIRE_SCOPE]) {
            $request->attributes->set(ResourceIndicatorsService::REQUEST_ATTRIBUTE, $resourceScopes);
        }

        return null;
    }

    private function activeClient(string $clientId): ?Client
    {
        if (! $this->metadataClients->isRegisteredWireUuid($clientId)) {
            return null;
        }

        /** @var Client|null $client */
        $client = Passport::client()->newQuery()
            ->whereKey($clientId)
            ->where('revoked', false)
            ->first();

        return $client;
    }

    private function isRegisteredRedirectUri(Client $client, mixed $redirectUri): bool
    {
        /** @var list<string> $registeredRedirectUris Passport casts the column to a list */
        $registeredRedirectUris = $client->getAttribute('redirect_uris');

        // Omitted (an empty value arrives as null): league falls back to the
        // client's URI only when it has exactly one.
        if ($redirectUri === null) {
            return count($registeredRedirectUris) === 1;
        }

        return is_string($redirectUri) && $this->redirectUriGuard->hasRegisteredRedirectUri($registeredRedirectUris, $redirectUri);
    }

    /**
     * A browser cannot show a JSON body. A document navigation
     * (`Sec-Fetch-Dest: document`, Fetch Metadata) gets the same status and
     * headers as an HTTP exception, which the product renders as its own error
     * page. An Inertia visit gets a 409 `X-Inertia-Location` to this same URL,
     * so that error page comes from the browser's full page load. Other
     * requests keep the JSON body, as does a browser that sends no Fetch
     * Metadata. None is a redirect to the client (RFC 6749 §4.1.2.1): the
     * location is this request's own path and raw query.
     */
    private static function forBrowser(Request $request, JsonResponse $refusal): Response
    {
        if ($request->header('X-Inertia') !== null) {
            return new Response('', Response::HTTP_CONFLICT, [
                'X-Inertia-Location' => $request->getRequestUri(),
                'Cache-Control' => 'no-store',
            ]);
        }

        if ($request->header('Sec-Fetch-Dest') !== 'document') {
            return $refusal;
        }

        /** @var array{error: string, error_description: string} $body set by oauthError() */
        $body = $refusal->getData(true);

        throw new HttpException(
            $refusal->getStatusCode(),
            $body['error_description'],
            headers: Arr::except($refusal->headers->all(), 'content-type'),
        );
    }

    /**
     * An RFC 6749 §5.2-shaped error body, never a redirect.
     */
    private static function oauthError(string $error, string $description, int $status = 400): JsonResponse
    {
        return new JsonResponse(['error' => $error, 'error_description' => $description], $status, ['Cache-Control' => 'no-store']);
    }
}
