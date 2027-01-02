<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Http\Middleware;

use Closure;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Qiick\McpOAuth\AccessTokenAuthenticator;
use Qiick\McpOAuth\ClientThrottleKey;
use Qiick\McpOAuth\Contracts\ApiKeyAuthenticatorContract;
use Qiick\McpOAuth\Contracts\McpCredentialBinderContract;
use Qiick\McpOAuth\Data\AuthorizationDecisionData;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Services\McpRequestMemoService;
use Qiick\McpOAuth\Services\OAuthExceptionReportService;
use SensitiveParameter;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Throwable;

/**
 * The `/mcp` Bearer authentication: one selection algorithm for the
 * product's API keys and the package's OAuth tokens, placed where a product
 * authenticates `/mcp`, before its own throttle:
 *
 * 1. the per-address failure brake answers 429 before the credential is read,
 *    or 503 `temporarily_unavailable` while its cache store is unreachable;
 * 2. no Bearer: 401 (McpChallengeMiddleware asks for credentials);
 * 3. an API-key-shaped Bearer goes to the product's ApiKeyAuthenticatorContract;
 * 4. OAuth on without usable Passport keys: 503 `temporarily_unavailable`;
 * 5. OAuth ready: AccessTokenAuthenticator, then the grant is bound;
 * 6. OAuth off: the token goes to the ApiKeyAuthenticatorContract, an unknown API key as before.
 *
 * Every 401 and 403, the product's included, counts one failure. Both authentication paths
 * bind through the product's McpCredentialBinderContract, so a tool sees the same
 * shape of credential either way.
 *
 * @api
 */
final class McpBearerAuthenticationMiddleware
{
    private const int FAILURE_WINDOW_SECONDS = 60;

    /** The identifier in the RateLimit fields; never the address (draft-ietf-httpapi-ratelimit-headers-12 §10). */
    private const string FAILURE_RATE_LIMIT_POLICY = 'mcp-auth-failures';

    public function __construct(
        private readonly McpOAuthServer $mcpOAuthServer,
        private readonly ApiKeyAuthenticatorContract $apiKeyAuthenticator,
        private readonly McpCredentialBinderContract $credentialBinder,
        private readonly ConfigRepository $config,
        private readonly Container $container,
    ) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(#[SensitiveParameter] Request $request, Closure $next): Response
    {
        $failureKey = 'mcp-auth-failures:v1:'.ClientThrottleKey::fromRequest($request);
        $maxFailures = BoundedPositiveInt::require(
            $this->config->get('mcp-oauth.mcp_auth_failures_per_minute'),
            'mcp_auth_failures_per_minute',
            BoundedPositiveInt::RATE_LIMIT_PER_MINUTE_MAX,
        );

        try {
            $retryAfter = RateLimiter::tooManyAttempts($failureKey, $maxFailures) ? RateLimiter::availableIn($failureKey) : null;
        } catch (Throwable $exception) {
            // Without its cache the brake cannot count: no credential is read.
            return $this->cacheUnavailable($exception);
        }

        if ($retryAfter !== null) {
            // Draft §2, §3 and §5: the brake is exhausted, so `a` is 0 and `w` equals Retry-After.
            return new JsonResponse(
                ['error' => 'temporarily_unavailable', 'error_description' => 'Too many failed attempts. Try again later.'],
                429,
                [
                    'Retry-After' => $retryAfter,
                    'RateLimit-Policy' => sprintf('"%s";q=%d;w=%d', self::FAILURE_RATE_LIMIT_POLICY, $maxFailures, self::FAILURE_WINDOW_SECONDS),
                    'RateLimit' => sprintf('"%s";a=0;w=%d', self::FAILURE_RATE_LIMIT_POLICY, $retryAfter),
                ],
            );
        }

        $request->attributes->set(McpRequestMemoService::class, new McpRequestMemoService);

        try {
            $response = $this->admit($request, static function (#[SensitiveParameter] Request $request) use ($next): Response {
                $request->attributes->remove(McpRequestMemoService::class);

                return $next($request);
            });
        } catch (HttpExceptionInterface $exception) {
            return $this->countFailure($failureKey, $exception->getStatusCode()) ?? throw $exception;
        } finally {
            $request->attributes->remove(McpRequestMemoService::class);
        }

        return $this->countFailure($failureKey, $response->getStatusCode()) ?? $response;
    }

    /**
     * @param  Closure(Request): Response  $next
     */
    private function admit(#[SensitiveParameter] Request $request, Closure $next): Response
    {
        $bearer = $request->bearerToken();

        if ($bearer === null || $bearer === '') {
            return new JsonResponse(['message' => 'Authentication required.'], 401);
        }

        if ($this->apiKeyAuthenticator->isApiKeyShaped($bearer)) {
            $this->credentialBinder->bindApiKey($request, $this->apiKeyAuthenticator->authenticate($request, $bearer));

            return $next($request);
        }

        // Not a failure for the failed-attempt limit: the
        // credential was never judged, and counting it would let anyone drain
        // the brake with junk tokens while the keys are missing and then lock
        // the address's API-key users out.
        if ($this->mcpOAuthServer->isEnabled() && ! $this->mcpOAuthServer->hasPassportKeys()) {
            return new JsonResponse(
                ['error' => 'temporarily_unavailable', 'error_description' => 'OAuth is unavailable because Passport keys are missing.'],
                503,
            );
        }

        if (! $this->mcpOAuthServer->isReady()) {
            $this->credentialBinder->bindApiKey($request, $this->apiKeyAuthenticator->authenticate($request, $bearer));

            return $next($request);
        }

        // Resolved only now: Passport's ResourceServer needs the keys, which
        // may be missing, or unused, while OAuth is off.
        $grantOrRefusal = $this->container->make(AccessTokenAuthenticator::class)->authenticate($request);

        if ($grantOrRefusal instanceof AuthorizationDecisionData) {
            return self::refusal($grantOrRefusal);
        }

        $this->credentialBinder->bindGrant($request, $grantOrRefusal);

        return $next($request);
    }

    /**
     * The package renders RFC 6750 for a refused token. The status carries the
     * error code (403 `insufficient_scope`, 401 `invalid_token`), which
     * McpChallengeMiddleware writes with the resource metadata.
     */
    private static function refusal(AuthorizationDecisionData $decision): JsonResponse
    {
        $status = $decision->error === 'insufficient_scope' ? 403 : 401;
        $challenge = McpChallengeMiddleware::challenge([
            'error_description' => $decision->description,
            'scope' => $decision->scope,
        ]);

        return new JsonResponse(
            ['error' => $decision->error, 'error_description' => $decision->description],
            $status,
            ['WWW-Authenticate' => $challenge],
        );
    }

    /** @return JsonResponse|null the 503 that replaces a refusal the brake could not count, so it never says whether a guess was wrong */
    private function countFailure(string $failureKey, int $status): ?JsonResponse
    {
        if ($status !== 401 && $status !== 403) {
            return null;
        }

        try {
            RateLimiter::hit($failureKey, self::FAILURE_WINDOW_SECONDS);
        } catch (Throwable $exception) {
            return $this->cacheUnavailable($exception);
        }

        return null;
    }

    private function cacheUnavailable(#[SensitiveParameter] Throwable $exception): JsonResponse
    {
        $this->container->make(ExceptionHandler::class)->report(OAuthExceptionReportService::forReporting('bearer rate limiter', $exception));

        return EnsureCacheAvailableMiddleware::unavailable();
    }
}
