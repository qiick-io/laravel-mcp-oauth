<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Cookie\QueueingFactory;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\RedirectResponse;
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

    private const int LIFETIME_SECONDS = 600;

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
            $expiresAt = now()->getTimestamp() + self::LIFETIME_SECONDS;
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

        $value = self::unexpiredCookie($request);
        $suffix = '&'.self::REFERENCE.'='.$reference;

        if ($value === null || ! str_ends_with($query, $suffix)
            || ! hash_equals(hash_hmac('sha256', substr($query, 0, -strlen($suffix)), $value), $reference)) {
            self::refuse();
        }

        $browserHash = hash('sha256', $value);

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

        $value = self::unexpiredCookie($request);

        if ($browserHash === null || $value === null || ! hash_equals($browserHash, hash('sha256', $value))) {
            self::refuse();
        }

        $request->attributes->set(self::REQUEST_ATTRIBUTE, $browserHash);
    }

    public static function claimKey(string $browserHash): string
    {
        return 'mcp-oauth:consent-browser-claim:v1:'.$browserHash;
    }

    public static function claimLifetimeSeconds(): int
    {
        return self::LIFETIME_SECONDS;
    }

    public function expire(Request $request): void
    {
        if ($request->attributes->has(self::REQUEST_ATTRIBUTE)) {
            $this->cookies->queue(self::cookie('', 1));
        }
    }

    private static function unexpiredCookie(Request $request): ?string
    {
        $value = $request->cookie(self::COOKIE);

        if (! is_string($value) || preg_match('/\A([0-9]{1,12})\.[a-zA-Z0-9]{48}\z/', $value, $matches) !== 1
            || (int) $matches[1] <= now()->getTimestamp()) {
            return null;
        }

        return $value;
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
