<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Http\Middleware;

use Closure;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Throwable;

/**
 * Runs before the throttle of an OAuth endpoint, the first to need the cache:
 * while its store is unreachable the client gets a 503 it can retry, not a 500.
 * One read, and nothing is let through without its limiter.
 *
 * @internal
 */
final class EnsureCacheAvailableMiddleware
{
    public function __construct(private readonly ExceptionHandler $exceptions) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        try {
            RateLimiter::attempts('mcp-oauth:cache-probe');
        } catch (Throwable $exception) {
            // A browser on the consent flow gets the application's 503 page.
            if ($request->routeIs('passport.authorizations.*') && ! $request->expectsJson()) {
                $this->exceptions->report($exception);

                throw new ServiceUnavailableHttpException(message: 'Connecting apps is temporarily unavailable. Try again later.', previous: $exception);
            }

            return self::unavailable($this->exceptions, $exception);
        }

        return $next($request);
    }

    /** The outage reaches the log; the client only learns that it can retry. */
    public static function unavailable(ExceptionHandler $exceptions, Throwable $exception): JsonResponse
    {
        $exceptions->report($exception);

        return new JsonResponse(['error' => 'temporarily_unavailable', 'error_description' => 'The service is temporarily unavailable. Try again later.'], 503);
    }
}
