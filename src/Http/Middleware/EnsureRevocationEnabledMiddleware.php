<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Qiick\McpOAuth\McpOAuthServer;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * Per-request gate for `oauth/revoke` (RFC 7009). The route is always registered, so a
 * route cache cannot miss it; while the product setting has revocation off, every method
 * answers the router's own 404 before the throttle, as if the route did not exist.
 *
 * @internal
 */
final class EnsureRevocationEnabledMiddleware
{
    public function __construct(
        private readonly McpOAuthServer $mcpOAuthServer,
    ) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        if (! $this->mcpOAuthServer->isRevocationEnabled()) {
            // Same message as EnsureMcpOAuthEnabledMiddleware and the router.
            throw new NotFoundHttpException(sprintf('The route %s could not be found.', $request->path()));
        }

        return $next($request);
    }
}
