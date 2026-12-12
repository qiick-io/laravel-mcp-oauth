<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Illuminate\Http\Request;
use Illuminate\Http\Response as IlluminateResponse;
use Illuminate\Support\Str;
use Laravel\Passport\Http\Controllers\ConvertsPsrResponses;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use Psr\Http\Message\ResponseInterface;
use Qiick\McpOAuth\McpOAuthServer;
use Symfony\Component\HttpFoundation\Response;

/**
 * Turns a decided authorization request into the redirect back to the client:
 *
 * - approved: league issues the code; denied: league's `access_denied`;
 * - every redirect to the client carries `iss` = the issuer (RFC 9207 §2),
 *   error redirects included;
 * - an Inertia visit gets a 409 `X-Inertia-Location` so the browser leaves
 *   for the client's origin with a full page load, without the package
 *   depending on Inertia.
 *
 * @internal
 */
final class AuthorizationResponseService
{
    use ConvertsPsrResponses;

    public function __construct(
        private readonly AuthorizationServer $authorizationServer,
        private readonly McpOAuthServer $mcpOAuthServer,
    ) {}

    /**
     * An approved request persists a code inside the caller's transaction.
     *
     * @throws OAuthServerException The caller renders the response after any rollback.
     */
    public function complete(Request $request, AuthorizationRequestInterface $authorizationRequest): Response
    {
        /** @var ResponseInterface $psrResponse */
        $psrResponse = app(ResponseInterface::class);

        $clientRedirect = $this->convertResponse(
            $this->authorizationServer->completeAuthorizationRequest($authorizationRequest, $psrResponse),
        );

        return $this->forClient($request, $clientRedirect);
    }

    public function forError(Request $request, OAuthServerException $exception): Response
    {
        /** @var ResponseInterface $psrResponse */
        $psrResponse = app(ResponseInterface::class);

        return $this->forClient($request, $this->convertResponse($exception->generateHttpResponse($psrResponse)));
    }

    /**
     * Sets `iss` on a redirect to the client and adapts it to Inertia; any
     * other response is returned as is.
     */
    public function forClient(Request $request, Response $response): Response
    {
        $location = $response->headers->get('Location');

        // Only redirects to the client carry a Location here.
        if ($location === null) {
            return $response;
        }

        $location = $this->withIssuer($location);
        $response->headers->set('Location', $location);

        if ($request->header('X-Inertia') === null) {
            return $response;
        }

        return new IlluminateResponse('', 409, ['X-Inertia-Location' => $location]);
    }

    /**
     * RFC 9207 §2.4: the client checks one `iss`. A registered redirect URI
     * may already carry an `iss` of its own (registered URIs have no
     * fragment), so every existing one is removed before ours is added.
     */
    private function withIssuer(string $location): string
    {
        [$locationWithoutQuery, $query] = explode('?', $location, 2) + [1 => ''];

        $keptPairs = array_filter(
            explode('&', $query),
            static fn (string $pair): bool => $pair !== '' && urldecode(Str::before($pair, '=')) !== 'iss',
        );
        $keptPairs[] = http_build_query(['iss' => $this->mcpOAuthServer->issuer()]);

        return $locationWithoutQuery.'?'.implode('&', $keptPairs);
    }
}
