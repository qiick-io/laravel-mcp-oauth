<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Http\Middleware;

use Closure;
use Illuminate\Cache\RateLimiter as CacheRateLimiter;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response as IlluminateResponse;
use Illuminate\Support\Facades\RateLimiter;
use Qiick\McpOAuth\Services\OAuthExceptionReportService;
use SensitiveParameter;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Throwable;

/**
 * Runs before the throttle of an OAuth endpoint, the first to need the cache:
 * while its store is unreachable the client gets a 503 it can retry, not a 500.
 * One read, and nothing is let through without its limiter. A limiter that
 * fails after that read gets the same answer.
 *
 * @internal
 */
final class EnsureCacheAvailableMiddleware
{
    public function __construct(private readonly ExceptionHandler $exceptions) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(#[SensitiveParameter] Request $request, Closure $next): Response
    {
        try {
            RateLimiter::attempts('mcp-oauth:cache-probe');
        } catch (Throwable $exception) {
            $this->exceptions->report(OAuthExceptionReportService::forReporting('cache check', $exception));

            return self::refuse($request);
        }

        $response = $next($request);
        // The router has already reported and rendered what a later middleware threw.
        $exception = $response instanceof IlluminateResponse || $response instanceof JsonResponse ? $response->exception : null;

        return $exception !== null && self::isLimiterFailure($exception) ? self::refuse($request) : $response;
    }

    /** The store answered the check above, then failed inside a rate limiter call: a write refused, or an outage in between. */
    private static function isLimiterFailure(Throwable $exception): bool
    {
        return array_any($exception->getTrace(), static fn (array $frame): bool => ($frame['class'] ?? null) === CacheRateLimiter::class);
    }

    private static function refuse(#[SensitiveParameter] Request $request): JsonResponse
    {
        // A browser on the consent flow gets the application's 503 page.
        if ($request->routeIs('passport.authorizations.*') && ! $request->expectsJson()) {
            throw new ServiceUnavailableHttpException(message: 'Connecting apps is temporarily unavailable. Try again later.');
        }

        return self::unavailable();
    }

    /** The caller reports the outage; the client only learns that it can retry. */
    public static function unavailable(): JsonResponse
    {
        return new JsonResponse(['error' => 'temporarily_unavailable', 'error_description' => 'The service is temporarily unavailable. Try again later.'], 503);
    }
}
