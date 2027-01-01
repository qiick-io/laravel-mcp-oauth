<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Http\Controllers;

use Illuminate\Http\Request;
use League\OAuth2\Server\Exception\OAuthServerException;
use Qiick\McpOAuth\Actions\DenyConsentAction;
use Qiick\McpOAuth\Services\AuthorizationResponseService;
use Qiick\McpOAuth\Services\PendingAuthorizationRequestService;
use SensitiveParameter;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * `DELETE oauth/authorize` (web, auth, verified; CSRF from the web group):
 * the user denied. The client receives `access_denied` with `state` and `iss`.
 * The pending request is claimed first, so a parallel Approve or Deny of the
 * same page is refused.
 *
 * @internal
 */
final class DenyClientController
{
    public function __construct(
        private readonly PendingAuthorizationRequestService $pendingAuthorizationRequests,
        private readonly DenyConsentAction $denyConsent,
        private readonly AuthorizationResponseService $authorizationResponses,
    ) {}

    public function __invoke(#[SensitiveParameter] Request $request): Response
    {
        $pendingAuthorizationRequest = $this->pendingAuthorizationRequests->claim($request);

        try {
            $this->denyConsent->execute($request, $pendingAuthorizationRequest);
        } catch (Throwable $failure) {
            // Nothing was recorded, so the user can deny again; after the
            // commit (a throwing listener) the claim stays consumed.
            $this->pendingAuthorizationRequests->release($request);

            throw $failure;
        }

        try {
            return $this->authorizationResponses->complete($request, $pendingAuthorizationRequest->authorizationRequest());
        } catch (OAuthServerException $denied) {
            return $this->authorizationResponses->forError($request, $denied);
        }
    }
}
