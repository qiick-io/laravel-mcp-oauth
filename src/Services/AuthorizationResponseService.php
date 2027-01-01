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
use SensitiveParameter;
use SensitiveParameterValue;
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

    private readonly SensitiveParameterValue $authorizationServer;

    public function __construct(
        #[SensitiveParameter] AuthorizationServer $authorizationServer,
        private readonly McpOAuthServer $mcpOAuthServer,
    ) {
        $this->authorizationServer = new SensitiveParameterValue($authorizationServer);
    }

    /**
     * An approved request persists a code inside the caller's transaction.
     *
     * @throws OAuthServerException The caller renders the response after any rollback.
     */
    public function complete(#[SensitiveParameter] Request $request, #[SensitiveParameter] AuthorizationRequestInterface $authorizationRequest): Response
    {
        /** @var ResponseInterface $psrResponse */
        $psrResponse = app(ResponseInterface::class);

        /** @var AuthorizationServer $authorizationServer */
        $authorizationServer = $this->authorizationServer->getValue();
        $clientRedirect = $this->convertResponse($authorizationServer->completeAuthorizationRequest($authorizationRequest, $psrResponse));

        return $this->forClient($request, $clientRedirect);
    }

    public function forError(#[SensitiveParameter] Request $request, #[SensitiveParameter] OAuthServerException $exception): Response
    {
        /** @var ResponseInterface $psrResponse */
        $psrResponse = app(ResponseInterface::class);

        return $this->forClient($request, $this->convertResponse($exception->generateHttpResponse($psrResponse)));
    }

    /**
     * Sets `iss` on a redirect to the client and adapts it to Inertia; any
     * other response is returned as is.
     */
    public function forClient(#[SensitiveParameter] Request $request, #[SensitiveParameter] Response $response): Response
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
    private function withIssuer(#[SensitiveParameter] string $location): string
    {
        [$locationWithoutQuery, $query] = explode('?', $location, 2) + [1 => ''];

        $keptPairs = array_filter(explode('&', $query), self::shouldKeepRedirectParameter(...));
        $keptPairs[] = http_build_query(['iss' => $this->mcpOAuthServer->issuer()]);

        return $locationWithoutQuery.'?'.implode('&', $keptPairs);
    }

    private static function shouldKeepRedirectParameter(#[SensitiveParameter] string $pair): bool
    {
        return $pair !== '' && urldecode(Str::before($pair, '=')) !== 'iss';
    }
}
