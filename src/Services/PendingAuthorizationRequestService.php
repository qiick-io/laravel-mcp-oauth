<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\Encryption\StringEncrypter;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use JsonException;
use Laravel\Passport\Bridge\Client as BridgeClient;
use Laravel\Passport\Bridge\Scope as BridgeScope;
use Laravel\Passport\Bridge\User as BridgeUser;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use LogicException;
use Qiick\McpOAuth\Data\GrantInstallationData;
use Qiick\McpOAuth\Data\PendingAuthorizationRequestData;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Exceptions\ClientMetadataUnavailableException;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\RedirectUriGuard;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;

/**
 * The authorization request the consent page was rendered for. Passport
 * leaves `authToken` and the serialized `authRequest` in the session; the
 * consent page moves `authRequest`, with the record of what it showed, to the
 * application cache ({@see self::remember()}). A cookie session thus stays
 * far below the 4,096-byte browser cookie limit (RFC 6265 §6.1) that the
 * serialized request exceeds; a dropped cookie silently lost the request.
 *
 * One cache entry per user holds that user's pending requests (the newest ten pages across browsers), each under a
 * hash of its `authToken` (never the token itself), so erasure forgets them
 * all and a decision or logout forgets its own. Erasure also leaves a
 * tombstone in the database ({@see self::erasedDigest()}): a write that began
 * before it, even one whose lock lease ran out, stores nothing a later read
 * would use. shortcut: the tombstone replaces the row a consent page writes
 * when it starts, so a person erased between sign-in and their very first
 * consent page has none; a product that needs that case fences sign-in itself. The value is encrypted and
 * authenticated with the application key, so a cache backend, its SQL
 * bindings in an error report or cache events see neither the requests (user,
 * state, PKCE challenge) nor a form token.
 *
 * Approve and deny accept it only when the posted `auth_token` matches the
 * session one and the cached record, the request belongs to the signed-in user, and its client is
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
        private readonly StringEncrypter $encrypter,
        private readonly RedirectUriGuard $redirectUriGuard,
        private readonly ClientMetadataRegistryService $metadataClients,
        private readonly ResourceIndicatorsService $resourceIndicators,
    ) {}

    /**
     * Called while the consent page renders, after Passport stored the request.
     *
     * @param  array{authToken: string, consentVersion: ?string, locale: string, resource: string, requestedProductScopes: list<string>, resourceScopes?: array<string, string>, installation?: array{installId: string, keyThumbprint: string}}  $renderedConsent
     */
    public function remember(Request $request, Authenticatable $user, array $renderedConsent): void
    {
        $authRequest = $request->session()->pull('authRequest');
        $tokenHash = hash('sha256', $renderedConsent['authToken']);
        unset($renderedConsent['authToken']);
        $entry = [
            'expiresAt' => now()->addMinutes(config()->integer('session.lifetime'))->getTimestamp(),
            // Base64: a client-controlled `state` need not be valid UTF-8.
            'authRequest' => is_string($authRequest) ? base64_encode($authRequest) : null,
            'renderedConsent' => $renderedConsent,
        ];

        // shortcut: keeps the newest 10 pending consent pages of a user across browsers; raise it if users run more in parallel.
        $this->updatePending(PassportUserIdentifier::of($user), static fn (array $pending): array => array_slice([...$pending, $tokenHash => $entry], -10));
    }

    /** The cache key of a user's pending requests: {@see McpOAuthEraser} forgets it. */
    public static function pendingKey(string $userIdentifier): string
    {
        return 'mcp-oauth:v1:pending-authorization:'.hash('sha256', $userIdentifier);
    }

    /** The lock every write of a user's pending requests and their erasure hold. */
    public static function pendingLockKey(string $userIdentifier): string
    {
        return 'mcp-oauth:v1:pending-authorization-lock:'.hash('sha256', $userIdentifier);
    }

    /** Forgets all of the user's pending requests, on erasure. */
    public function forgetFor(string $userIdentifier): void
    {
        $this->withUserLock($userIdentifier, fn (): bool => $this->cache->forget(self::pendingKey($userIdentifier)));
    }

    /** Forgets the pending request of one consent page, on a decision, a refusal or logout. */
    public function forgetPage(string $userIdentifier, string $authToken): void
    {
        $tokenHash = hash('sha256', $authToken);
        $this->updatePending($userIdentifier, static function (array $pending) use ($tokenHash): array {
            unset($pending[$tokenHash]);

            return $pending;
        });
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

        $signedInUser = self::signedInUser($request);
        $pending = $signedInUser === null ? [] : $this->pending(PassportUserIdentifier::of($signedInUser));
        $entry = $pending[hash('sha256', $sessionAuthToken)] ?? null;

        if ($entry === null) {
            $this->refuse($request);
        }

        $renderedConsent = $entry['renderedConsent'];

        $authorizationRequest = unserialize(base64_decode($entry['authRequest']), ['allowed_classes' => [
            AuthorizationRequest::class,
            BridgeClient::class,
            BridgeScope::class,
            BridgeUser::class,
        ]]);

        if (! $authorizationRequest instanceof AuthorizationRequestInterface) {
            $this->refuse($request);
        }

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

        // The loser leaves the pending request alone: the claimant may roll back and release it for a retry.
        if (! $this->cache->add(self::claimKey($request), true, now()->addMinutes(config()->integer('session.lifetime')))) {
            throw new AccessDeniedHttpException('There is no pending authorization request for this user.');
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
        $user = self::signedInUser($request);

        if ($user !== null && is_string($authToken)) {
            $this->forgetPage(PassportUserIdentifier::of($user), $authToken);
        }
    }

    /**
     * The user's unexpired pending requests by token hash; empty when the entry is missing, forged or unreadable.
     *
     * @return array<array-key, array{expiresAt: int, authRequest: string, renderedConsent: array<mixed>}>
     */
    private function pending(string $userIdentifier): array
    {
        if ($this->isErased($userIdentifier)) {
            return [];
        }

        $cached = $this->cache->get(self::pendingKey($userIdentifier));

        try {
            $pending = is_string($cached) ? json_decode($this->encrypter->decryptString($cached), true, flags: JSON_THROW_ON_ERROR) : [];
        } catch (DecryptException|JsonException) {
            return [];
        }

        $now = now()->getTimestamp();
        $unexpired = [];

        foreach (is_array($pending) ? $pending : [] as $tokenHash => $entry) {
            // A page needs its deadline, its request and the record of what it showed.
            if (is_array($entry) && is_int($entry['expiresAt'] ?? null) && $entry['expiresAt'] > $now && is_string($entry['authRequest'] ?? null)
                && is_array($entry['renderedConsent'] ?? null) && isset($entry['renderedConsent']['requestedProductScopes'])) {
                $unexpired[$tokenHash] = [
                    'expiresAt' => $entry['expiresAt'],
                    'authRequest' => $entry['authRequest'],
                    'renderedConsent' => $entry['renderedConsent'],
                ];
            }
        }

        return $unexpired;
    }

    /**
     * Rewrites the user's entry under the user's lock, so no page is lost to a parallel update.
     *
     * @param  Closure(array<array-key, array{expiresAt: int, authRequest: string, renderedConsent: array<mixed>}>): array<array-key, array{expiresAt: int, authRequest: ?string, renderedConsent: array<mixed>}>  $change
     */
    private function updatePending(string $userIdentifier, Closure $change): void
    {
        $this->withUserLock($userIdentifier, function () use ($userIdentifier, $change): void {
            $key = self::pendingKey($userIdentifier);
            // An erased user gets no page back: a write that began before the erasure is refused here.
            $pending = $this->isErased($userIdentifier) ? [] : $change($this->pending($userIdentifier));

            if ($pending === []) {
                $this->cache->forget($key);

                return;
            }

            $this->cache->put(
                $key,
                $this->encrypter->encryptString(json_encode($pending, JSON_THROW_ON_ERROR)),
                Date::createFromTimestamp(max(array_map(static fn (array $entry): int => $entry['expiresAt'], $pending))),
            );
        });
    }

    /**
     * Every write of a user's entry and its erasure hold the same lock: an update that read the
     * entry before an erasure cannot write it back afterwards.
     *
     * @throws LockTimeoutException when another request holds the lock for longer than it lasts
     */
    private function withUserLock(string $userIdentifier, Closure $callback): void
    {
        $store = $this->cache->getStore();

        if (! $store instanceof LockProvider) {
            throw new LogicException('MCP OAuth needs a cache store with atomic locks for pending consent requests.');
        }

        // Long enough for one read and write of the entry; a lock left by a dead process expires with it.
        $lockSeconds = 10;
        $store->lock(self::pendingLockKey($userIdentifier), $lockSeconds)->block($lockSeconds, $callback);
    }

    /**
     * The person's row in `oauth_pending_authorization_subjects`, written before every consent page
     * resolves its options. The eraser replaces it with the tombstone below in its transaction.
     */
    public static function subjectDigest(string $userIdentifier): string
    {
        return hash('sha256', $userIdentifier);
    }

    /** The tombstone: once it exists, no pending request of the person is stored or used again. */
    public static function erasedDigest(string $userIdentifier): string
    {
        return hash('sha256', 'erased:'.$userIdentifier);
    }

    public static function subjects(): Builder
    {
        $connection = config('passport.connection');

        return DB::connection(is_string($connection) ? $connection : null)->table('oauth_pending_authorization_subjects')->useWritePdo();
    }

    /** Called when a consent page starts to render, so an erasure that runs during the render leaves a tombstone. */
    public function registerSubject(Authenticatable $user): void
    {
        self::subjects()->insertOrIgnore(['subject_digest' => self::subjectDigest(PassportUserIdentifier::of($user)), 'created_at' => Date::now('UTC')]);
    }

    private function isErased(string $userIdentifier): bool
    {
        return self::subjects()->where('subject_digest', self::erasedDigest($userIdentifier))->exists();
    }

    private static function signedInUser(Request $request): ?Authenticatable
    {
        $guard = config('passport.guard');

        return $request->user(is_string($guard) && $guard !== '' ? $guard : null);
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
