<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Services\ConsentBrowserService;
use Symfony\Component\HttpFoundation\Response;

/** Starts and verifies the optional browser-bound authorization continuation.
 *
 * @internal
 */
final class BindConsentBrowserMiddleware
{
    public function __construct(
        private readonly ConsentBrowserService $browser,
        private readonly McpOAuthServer $server,
    ) {}

    /** @param  Closure(Request): Response  $next */
    public function handle(Request $request, Closure $next): Response
    {
        $prompt = $request->string('prompt')->explode(' ')->map(static fn (string $prompt): string => trim($prompt));

        if (! ConsentBrowserService::isEnabled() || $prompt->contains('none')) {
            return $next($request);
        }

        $redirect = $this->browser->authorize($request, $this->server->issuer().'/oauth/authorize');

        if ($redirect !== null) {
            return $redirect;
        }

        $response = $next($request);

        // Laravel normalizes intended URLs. The continuation signs the raw query.
        if ($response->isRedirect() && $request->session()->get('url.intended') === $request->fullUrl()) {
            $request->session()->put('url.intended', $this->server->issuer().$request->getRequestUri());
        }

        $response->headers->set('Referrer-Policy', 'same-origin');
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }
}
