<?php

declare(strict_types=1);

namespace Qiick\McpOAuth;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Laravel\Mcp\Server\Http\Controllers\OAuthRegisterController;
use LogicException;
use Qiick\McpOAuth\Http\Controllers\ApproveClientController;
use Qiick\McpOAuth\Http\Controllers\AuthorizationServerJwksController;
use Qiick\McpOAuth\Http\Controllers\AuthorizationServerMetadataController;
use Qiick\McpOAuth\Http\Controllers\AuthorizeClientController;
use Qiick\McpOAuth\Http\Controllers\DenyClientController;
use Qiick\McpOAuth\Http\Controllers\IssueTokenController;
use Qiick\McpOAuth\Http\Controllers\ProtectedResourceMetadataController;
use Qiick\McpOAuth\Http\Controllers\RegisterClientController;
use Qiick\McpOAuth\Http\Controllers\RevokeTokenController;
use Qiick\McpOAuth\Http\Middleware\BindConsentBrowserMiddleware;
use Qiick\McpOAuth\Http\Middleware\EnsureCacheAvailableMiddleware;
use Qiick\McpOAuth\Http\Middleware\EnsureMcpOAuthEnabledMiddleware;
use Qiick\McpOAuth\Http\Middleware\EnsureRevocationEnabledMiddleware;
use Qiick\McpOAuth\Http\Middleware\UsePrimaryPassportConnectionMiddleware;
use Qiick\McpOAuth\Http\Middleware\ValidateAuthorizationRequestMiddleware;
use Qiick\McpOAuth\Http\Middleware\ValidateTokenRequestMiddleware;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Symfony\Component\HttpKernel\Exception\MethodNotAllowedHttpException;

/**
 * Registers the package OAuth HTTP surface the product calls from routes/mcp.php:
 * DCR, the token, revocation and authorization endpoints with
 * consent, and the RFC 8414 / RFC 9728 discovery documents. It replaces
 * `Mcp::oauthRoutes()`; the product does not call that. Throws when a foreign `passport.*` route is
 * already present.
 *
 * Every route, every HTTP method of `oauth/*` included, sits behind
 * {@see EnsureMcpOAuthEnabledMiddleware} so that, with OAuth off, the path is
 * indistinguishable from a route that was never registered.
 *
 * @api
 */
final class McpOAuthRoutes
{
    /** @param  class-string|null  $consentPreviewController  a product's read-only effective access endpoint */
    public static function register(?string $consentPreviewController = null): void
    {
        self::assertNoForeignPassportRoutes();

        Route::middleware([EnsureMcpOAuthEnabledMiddleware::class])->group(static function () use ($consentPreviewController): void {
            // Non-POST methods share the off-gate. When OAuth is on they 405;
            // when off the middleware already answered the router's 404.
            // The router adds HEAD to every GET route. QUERY is listed because Laravel 13
            // routes it; unlisted, it would answer 405 and reveal a path that is off.
            Route::match(
                ['GET', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'QUERY'],
                'oauth/register',
                static function (): never {
                    throw new MethodNotAllowedHttpException(['POST']);
                },
            );

            Route::post('oauth/register', RegisterClientController::class)
                ->middleware([EnsureCacheAvailableMiddleware::class, 'throttle:mcp-oauth-register'])
                ->name('mcp-oauth.register');

            self::registerTokenRoutes();

            // Always registered: the controller answers 404 while the product setting has revocation off.
            self::registerRevocationRoutes();

            self::registerAuthorizationRoutes($consentPreviewController);
            self::registerDiscoveryRoutes();

            Route::get('oauth/jwks', AuthorizationServerJwksController::class)->name('mcp-oauth.jwks');
            self::refuseWrites('oauth/jwks');
        });

        // ->name() is applied after addRoute; rebuild so Route::has() sees it.
        Route::getRoutes()->refreshNameLookups();
    }

    /**
     * Token endpoint. Stateless: no `web` group, so no
     * session and no CSRF, as RFC 6749 §3.2 expects of a client-facing API.
     * The throttle runs before the request checks, so refusals count too.
     */
    private static function registerTokenRoutes(): void
    {
        Route::match(['GET', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'QUERY'], 'oauth/token', static function (): never {
            throw new MethodNotAllowedHttpException(['POST']);
        });

        Route::post('oauth/token', [IssueTokenController::class, 'issueToken'])
            ->middleware([EnsureCacheAvailableMiddleware::class, 'throttle:mcp-oauth-token', UsePrimaryPassportConnectionMiddleware::class, ValidateTokenRequestMiddleware::class])
            ->name('passport.token');
    }

    /**
     * RFC 7009 revocation. Stateless like the token
     * endpoint, with its own `mcp-oauth-revoke` limiter.
     */
    private static function registerRevocationRoutes(): void
    {
        Route::match(['GET', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'QUERY'], 'oauth/revoke', static function (): never {
            throw new MethodNotAllowedHttpException(['POST']);
        })->middleware(EnsureRevocationEnabledMiddleware::class);

        Route::post('oauth/revoke', RevokeTokenController::class)
            ->middleware([EnsureRevocationEnabledMiddleware::class, EnsureCacheAvailableMiddleware::class, 'throttle:mcp-oauth-revoke', UsePrimaryPassportConnectionMiddleware::class])
            ->name('mcp-oauth.revoke');
    }

    /**
     * RFC 8414 and RFC 9728 documents. They replace
     * `Mcp::oauthRoutes()`, which a product must not call: its documents are
     * built from the request Host and sit outside the off-gate. The root
     * serves the MCP defaults. Each registered resource gets its own nested
     * protected resource document under the same issuer.
     */
    private static function registerDiscoveryRoutes(): void
    {
        $mcpOAuthServer = app(McpOAuthServer::class);
        $mcpPath = Str::after($mcpOAuthServer->resourceIdentifier(), $mcpOAuthServer->issuer().'/');

        Route::get('.well-known/oauth-authorization-server', AuthorizationServerMetadataController::class)
            ->name('mcp-oauth.authorization-server');
        self::refuseWrites('.well-known/oauth-authorization-server');

        // Some MCP clients look for it under the resource path; any other path
        // would name an issuer that is not this one (RFC 8414 §3.3).
        Route::get('.well-known/oauth-authorization-server/'.$mcpPath, AuthorizationServerMetadataController::class)
            ->name('mcp-oauth.authorization-server.mcp');
        self::refuseWrites('.well-known/oauth-authorization-server/'.$mcpPath);

        Route::get('.well-known/oauth-protected-resource', ProtectedResourceMetadataController::class)
            ->name('mcp-oauth.protected-resource');
        self::refuseWrites('.well-known/oauth-protected-resource');

        // Never laravel/mcp's `mcp.oauth.protected-resource.nested` name: its
        // AddWwwAuthenticateHeader adds a `resource_metadata` pointer to the
        // /mcp 401 as soon as a route has that name, built from the request
        // host and shown even while OAuth is off (when it would lead to a 404).
        // The package's own challenge comes with the /mcp Bearer authentication; until then
        // clients find these documents at the well-known paths.
        Route::get('.well-known/oauth-protected-resource/'.$mcpPath, ProtectedResourceMetadataController::class)
            ->name('mcp-oauth.protected-resource.mcp');
        self::refuseWrites('.well-known/oauth-protected-resource/'.$mcpPath);

        foreach ($mcpOAuthServer->registeredResources() as $resource) {
            $resourcePath = Str::after($resource->identifier, $mcpOAuthServer->issuer().'/');
            self::refuseWrites('.well-known/oauth-protected-resource/'.$resourcePath);
            Route::get('.well-known/oauth-protected-resource/'.$resourcePath, ProtectedResourceMetadataController::class)
                ->defaults('resourceIdentifier', $resource->identifier);
        }
    }

    /** Every other method, so the router cannot answer 405 or a synthesized OPTIONS before the off-gate. */
    private static function refuseWrites(string $path): void
    {
        Route::match(['POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'QUERY'], $path, static function (): never {
            throw new MethodNotAllowedHttpException(['GET', 'HEAD']);
        });
    }

    /**
     * Authorization endpoint and consent. Inside the
     * off-gate, so `web` (session, CSRF) and the framing headers only run once
     * OAuth is on: off, the path answers exactly like a missing route.
     * laravel/mcp's global AddAuthorizationFramingHeaders sets
     * `X-Frame-Options: DENY` and `frame-ancestors 'none'` on the
     * `passport.authorizations.*` names, error responses included. It appends
     * its policy, so adding the middleware here would send the header twice.
     */
    private static function registerAuthorizationRoutes(?string $consentPreviewController): void
    {
        Route::middleware([EnsureCacheAvailableMiddleware::class, 'web', 'throttle:mcp-oauth-authorize'])
            ->group(static function () use ($consentPreviewController): void {
                // Named under passport.authorizations.* so the framing middleware covers it.
                Route::match(['PUT', 'PATCH', 'OPTIONS', 'QUERY'], 'oauth/authorize', static function (): never {
                    throw new MethodNotAllowedHttpException(['GET', 'HEAD', 'POST', 'DELETE']);
                })->name('passport.authorizations.unsupported-method');

                if ($consentPreviewController !== null) {
                    // Every other method, so the router cannot answer 405 or a synthesized OPTIONS before the off-gate.
                    Route::match(['POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'QUERY'], 'oauth/authorize/effective-access', static function (): never {
                        throw new MethodNotAllowedHttpException(['GET', 'HEAD']);
                    })->name('passport.authorizations.effective-access-unsupported-method');
                }

                Route::get('oauth/authorize', [AuthorizeClientController::class, 'authorize'])
                    ->middleware([UsePrimaryPassportConnectionMiddleware::class, ValidateAuthorizationRequestMiddleware::class, BindConsentBrowserMiddleware::class])
                    ->name('passport.authorizations.authorize');

                $guard = config('passport.guard');
                $authentication = is_string($guard) && $guard !== '' ? 'auth:'.$guard : 'auth';

                Route::middleware([$authentication, 'verified', UsePrimaryPassportConnectionMiddleware::class])->group(static function () use ($consentPreviewController): void {
                    Route::post('oauth/authorize', ApproveClientController::class)
                        ->name('passport.authorizations.approve');

                    Route::delete('oauth/authorize', DenyClientController::class)
                        ->name('passport.authorizations.deny');

                    if ($consentPreviewController !== null) {
                        Route::get('oauth/authorize/effective-access', $consentPreviewController)
                            ->withoutMiddleware('throttle:mcp-oauth-authorize')
                            ->middleware('throttle:mcp-oauth-consent-preview')
                            ->name('passport.authorizations.effective-access');
                    }
                });
            });
    }

    /**
     * What stops the package from serving the endpoints its metadata
     * advertises, for switch-on and `mcp-oauth:check`. Each
     * advertised URL (authorize, approve, deny, token, register, revoke when
     * it is advertised, both metadata documents, and the nested protected
     * resource URL of the WWW-Authenticate challenge) is matched against the live
     * route collection as a request to the issuer would be, host included,
     * and the route it selects must be the package's controller. A route
     * name proves nothing: a prefixed mount, a mount for another domain or a
     * foreign handler under the same URL would pass it. Also lists foreign
     * `passport.*` routes and laravel/mcp's own OAuth routes.
     *
     * @return list<string>
     *
     * @internal
     */
    public static function servingProblems(): array
    {
        $mcpOAuthServer = app(McpOAuthServer::class);
        $issuer = $mcpOAuthServer->issuer();
        $metadata = $mcpOAuthServer->authorizationServerMetadata();
        /** @var string $authorizationEndpoint */
        $authorizationEndpoint = $metadata['authorization_endpoint'];
        /** @var string $tokenEndpoint */
        $tokenEndpoint = $metadata['token_endpoint'];
        /** @var string $registrationEndpoint */
        $registrationEndpoint = $metadata['registration_endpoint'];

        $advertisedEndpoints = [
            ['GET', $authorizationEndpoint, AuthorizeClientController::class],
            ['POST', $authorizationEndpoint, ApproveClientController::class],
            ['DELETE', $authorizationEndpoint, DenyClientController::class],
            ['POST', $tokenEndpoint, IssueTokenController::class],
            ['POST', $registrationEndpoint, RegisterClientController::class],
            ['GET', $issuer.'/.well-known/oauth-authorization-server', AuthorizationServerMetadataController::class],
            ['GET', $issuer.'/.well-known/oauth-protected-resource', ProtectedResourceMetadataController::class],
            // The URL the /mcp challenge advertises in WWW-Authenticate.
            ['GET', $mcpOAuthServer->protectedResourceMetadataUrl(), ProtectedResourceMetadataController::class],
        ];
        $revocationEndpoint = $mcpOAuthServer->revocationEndpointUrl();

        if (isset($metadata['jwks_uri'])) {
            $advertisedEndpoints[] = ['GET', $issuer.'/oauth/jwks', AuthorizationServerJwksController::class];
        }

        foreach ($mcpOAuthServer->registeredResources() as $resource) {
            $resourcePath = Str::after($resource->identifier, $issuer.'/');
            $advertisedEndpoints[] = ['GET', $issuer.'/.well-known/oauth-protected-resource/'.$resourcePath, ProtectedResourceMetadataController::class];
        }

        if ($revocationEndpoint !== null) {
            $advertisedEndpoints[] = ['POST', $revocationEndpoint, RevokeTokenController::class];
        }

        $problems = [];

        foreach ($advertisedEndpoints as [$method, $url, $controllerClass]) {
            try {
                $selectedRoute = Route::getRoutes()->match(Request::create($url, $method));
            } catch (HttpException) {
                $problems[] = "{$method} {$url} is not served";

                continue;
            }

            if ($selectedRoute->getControllerClass() !== $controllerClass) {
                $problems[] = "{$method} {$url} is served by another handler";
            }
        }

        foreach (self::foreignPassportRouteNames() as $routeName) {
            $problems[] = "foreign Passport route {$routeName}";
        }

        foreach (self::laravelMcpOAuthRouteNames() as $routeName) {
            $problems[] = "laravel/mcp OAuth route {$routeName}";
        }

        return $problems;
    }

    /**
     * laravel/mcp's own OAuth routes (`Mcp::oauthRoutes()`): its nested
     * discovery documents build every endpoint and the resource from the
     * request Host, and its registration has none of the package's guards.
     * The package's routes replace them, so beside OAuth
     * they must not be mounted. laravel/mcp skips its root documents once the
     * package registered those paths.
     *
     * @return list<string>
     *
     * @internal
     */
    public static function laravelMcpOAuthRouteNames(): array
    {
        $laravelMcpRouteNames = [];

        foreach (Route::getRoutes()->getRoutes() as $route) {
            $routeName = (string) $route->getName();
            $isNestedDocument = in_array($routeName, ['mcp.oauth.protected-resource.nested', 'mcp.oauth.authorization-server.nested'], true);

            if ($isNestedDocument || $route->getControllerClass() === OAuthRegisterController::class) {
                $laravelMcpRouteNames[] = $routeName;
            }
        }

        return $laravelMcpRouteNames;
    }

    /**
     * `passport.*` routes registered by someone else, such as a Passport IdP,
     * for `mcp-oauth:check`.
     *
     * @return list<string>
     *
     * @internal
     */
    public static function foreignPassportRouteNames(): array
    {
        // The `passport.*` routes this package registers. A local list, not a
        // class constant: pcov never covers a constant, so mutation could not
        // test the names.
        $packageRouteNames = [
            'passport.token',
            'passport.authorizations.authorize',
            'passport.authorizations.approve',
            'passport.authorizations.deny',
            'passport.authorizations.effective-access',
            'passport.authorizations.effective-access-unsupported-method',
            'passport.authorizations.unsupported-method',
        ];
        $foreignRouteNames = [];

        foreach (Route::getRoutes()->getRoutes() as $route) {
            $routeName = $route->getName();

            if (is_string($routeName) && str_starts_with($routeName, 'passport.') && ! in_array($routeName, $packageRouteNames, true)) {
                $foreignRouteNames[] = $routeName;
            }
        }

        return $foreignRouteNames;
    }

    /**
     * Until this package registers its own `passport.*` names (token /
     * authorize / revoke), any existing `passport.*` route means a foreign
     * Passport IdP is already wired.
     *
     * @throws LogicException
     */
    private static function assertNoForeignPassportRoutes(): void
    {
        foreach (Route::getRoutes()->getRoutes() as $route) {
            $routeName = $route->getName();

            if (! is_string($routeName) || ! str_starts_with($routeName, 'passport.')) {
                continue;
            }

            throw new LogicException(
                "McpOAuthRoutes::register() refuses to run beside foreign Passport route [{$routeName}]. ".
                'This package requires exclusive ownership of the Passport OAuth routes.',
            );
        }
    }
}
