<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Cookie\QueueingFactory;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

/** Binds the consent continuation and its single decision to a separate browser cookie.
 *
 * @internal
 */
final class ConsentBrowserService
{
    public const string REQUEST_ATTRIBUTE = 'mcpOAuthConsentBrowserHash';

    private const string COOKIE = '__Host-mcp-oauth-consent';

    private const string REFERENCE = 'mcp_consent';

    private const string PAGE_DEADLINE_ATTRIBUTE = 'mcpOAuthConsentPageDeadline';

    public function __construct(
        private readonly CacheRepository $cache,
        private readonly QueueingFactory $cookies,
    ) {}

    public static function isEnabled(): bool
    {
        return config()->boolean('mcp-oauth.bind_consent_to_browser', false);
    }

    /** The first request returns a continuation. Only the matching browser can render it. */
    public function authorize(Request $request, string $endpoint): ?RedirectResponse
    {
        $query = $request->server->get('QUERY_STRING');

        if (! is_string($query)) {
            self::refuse();
        }

        $reference = $request->query->all()[self::REFERENCE] ?? null;

        if ($reference === null) {
            $expiresAt = now()->getTimestamp() + self::claimLifetimeSeconds();
            $value = $expiresAt.'.'.Str::random(48);
            // Preserve the wire query, including repeated RFC 8707 resource parameters.
            $url = $endpoint.'?'.$query.'&'.self::REFERENCE.'='.hash_hmac('sha256', $query, $value);
            $response = new RedirectResponse($url, headers: ['Cache-Control' => 'no-store', 'Referrer-Policy' => 'no-referrer']);
            $response->headers->setCookie(self::cookie($value, $expiresAt));

            return $response;
        }

        if (! is_string($reference)) {
            self::refuse();
        }

        $cookie = self::unexpiredCookie($request);
        $suffix = '&'.self::REFERENCE.'='.$reference;

        if ($cookie === null || ! str_ends_with($query, $suffix)
            || ! hash_equals(hash_hmac('sha256', substr($query, 0, -strlen($suffix)), $cookie['initialValue']), $reference)) {
            self::refuse();
        }

        $browserHash = hash('sha256', $cookie['initialValue']);

        if ($this->cache->has(self::claimKey($browserHash))) {
            self::refuse();
        }

        $request->attributes->set(self::REQUEST_ATTRIBUTE, $browserHash);

        return null;
    }

    public function requireMatch(Request $request, ?string $browserHash): void
    {
        if ($browserHash === null && ! self::isEnabled()) {
            return;
        }

        $cookie = self::unexpiredCookie($request);

        if ($browserHash === null || $cookie === null || ! hash_equals($browserHash, hash('sha256', $cookie['initialValue']))) {
            self::refuse();
        }

        $request->attributes->set(self::REQUEST_ATTRIBUTE, $browserHash);
    }

    /** Give the rendered page a fresh decision window while keeping the original browser proof. */
    public function deadlineForPage(Request $request, int $expiresAt): int
    {
        if (! $request->attributes->has(self::REQUEST_ATTRIBUTE)) {
            return $expiresAt;
        }

        $cookie = self::parseCookie($request) ?? self::refuse();

        if ($cookie['decisionExpiresAt'] !== null) {
            return $cookie['decisionExpiresAt'];
        }

        // The continuation was verified before rendering. Keep the same hash and single-use claim.
        $request->attributes->set(self::PAGE_DEADLINE_ATTRIBUTE, $expiresAt);

        return $expiresAt;
    }

    public function attachPageCookie(Request $request, Response $response): void
    {
        $expiresAt = $request->attributes->get(self::PAGE_DEADLINE_ATTRIBUTE);

        if ($response->isSuccessful() && is_int($expiresAt)) {
            $cookie = self::parseCookie($request) ?? self::refuse();
            $response->headers->setCookie(self::cookie($cookie['initialValue'].'.'.$expiresAt, $expiresAt));
        }
    }

    public static function claimKey(string $browserHash): string
    {
        return 'mcp-oauth:consent-browser-claim:v1:'.$browserHash;
    }

    public static function claimLifetimeSeconds(): int
    {
        return 600;
    }

    public function expire(Request $request): void
    {
        if ($request->attributes->has(self::REQUEST_ATTRIBUTE)) {
            $this->cookies->queue(self::cookie('', 1));
        }
    }

    /** @return array{initialValue: string, initialExpiresAt: int, decisionExpiresAt: int|null}|null */
    private static function unexpiredCookie(Request $request): ?array
    {
        $cookie = self::parseCookie($request);

        return $cookie !== null && ($cookie['decisionExpiresAt'] ?? $cookie['initialExpiresAt']) > now()->getTimestamp()
            ? $cookie
            : null;
    }

    /** @return array{initialValue: string, initialExpiresAt: int, decisionExpiresAt: int|null}|null */
    private static function parseCookie(Request $request): ?array
    {
        $value = $request->cookie(self::COOKIE);

        if (! is_string($value) || preg_match('/\A(([0-9]{1,12})\.[a-zA-Z0-9]{48})(?:\.([0-9]{1,12}))?\z/', $value, $matches) !== 1) {
            return null;
        }

        return [
            'initialValue' => $matches[1],
            'initialExpiresAt' => (int) $matches[2],
            'decisionExpiresAt' => isset($matches[3]) ? (int) $matches[3] : null,
        ];
    }

    private static function cookie(string $value, int $expiresAt): Cookie
    {
        return new Cookie(self::COOKIE, $value, $expiresAt, '/', null, true, true, false, Cookie::SAMESITE_LAX);
    }

    public static function refuse(): never
    {
        throw new AccessDeniedHttpException('This consent request is unavailable. Restart authorization in the browser that will approve or deny it.');
    }
}
