<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Http\Controllers;

use Illuminate\Http\Request;
use League\OAuth2\Server\Exception\OAuthServerException;
use Qiick\McpOAuth\Actions\ApproveConsentAction;
use Qiick\McpOAuth\Services\AuthorizationResponseService;
use Qiick\McpOAuth\Services\PendingAuthorizationRequestService;
use SensitiveParameter;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\ConflictHttpException;
use Throwable;

/**
 * `POST oauth/authorize` (web, auth, verified; CSRF from the web group): the
 * user approved. The pending request is claimed first, so a parallel Approve
 * or Deny of the same page is refused, and consumed only after the approval
 * is recorded, so a validation error leaves the form usable.
 *
 * @internal
 */
final class ApproveClientController
{
    public function __construct(
        private readonly PendingAuthorizationRequestService $pendingAuthorizationRequests,
        private readonly ApproveConsentAction $approveConsent,
        private readonly AuthorizationResponseService $authorizationResponses,
    ) {}

    public function __invoke(#[SensitiveParameter] Request $request): Response
    {
        $pendingAuthorizationRequest = $this->pendingAuthorizationRequests->claimApproval($request);

        try {
            return $this->approveConsent->execute($request, $pendingAuthorizationRequest);
        } catch (ConflictHttpException $consentTextChanged) {
            // A stale page cannot be approved later either.
            $this->pendingAuthorizationRequests->consume($request);

            throw $consentTextChanged;
        } catch (OAuthServerException $issuanceFailure) {
            // The approval has rolled back. The pending form can still be retried.
            $this->pendingAuthorizationRequests->release($request);

            return $this->authorizationResponses->forError($request, $issuanceFailure);
        } catch (Throwable $failure) {
            // A validation error or a failed write recorded nothing; after the
            // commit (a throwing listener) the claim stays consumed.
            $this->pendingAuthorizationRequests->release($request);

            throw $failure;
        }

    }
}
