<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Http\Request;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Data\PendingAuthorizationRequestData;
use Qiick\McpOAuth\Events\McpConsentDeniedEvent;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\ConsentPageService;
use Qiick\McpOAuth\Services\PendingAuthorizationRequestService;
use SensitiveParameter;

/**
 * The signed-in user denied the client: no grant
 * and no credential change, one `denied` consent record kept 90 days so a
 * refused phishing attempt leaves evidence,
 * McpConsentDeniedEvent, and the request marked denied so league answers
 * `access_denied` to the client.
 *
 * @internal
 */
final class DenyConsentAction
{
    public function __construct(
        private readonly ConsentPageService $consentPages,
        private readonly RecordConsentDecisionAction $recordConsentDecision,
        private readonly Dispatcher $events,
        private readonly AuditLoggerContract $auditLogger,
        private readonly PendingAuthorizationRequestService $pendingAuthorizationRequests,
    ) {}

    public function execute(#[SensitiveParameter] Request $request, PendingAuthorizationRequestData $pendingAuthorizationRequest): void
    {
        $authorizationRequest = $pendingAuthorizationRequest->authorizationRequest();
        $clientInfo = $this->consentPages->clientInfo($pendingAuthorizationRequest->client, $authorizationRequest->getRedirectUri());
        $redirectUri = $authorizationRequest->getRedirectUri() ?? $clientInfo->redirectUris[0];

        // The evidence and its audit entry together: a failed audit leaves no
        // row, and the pending request (consumed only on success) can be
        // denied again without a second one.
        OAuthConsentRecord::query()->getConnection()->transaction(function () use ($request, $pendingAuthorizationRequest, $redirectUri, $clientInfo): void {
            $this->recordConsentDecision->execute($request, $pendingAuthorizationRequest, $redirectUri, $clientInfo, null, null);
            $this->auditLogger->record('oauth_consent_denied', $pendingAuthorizationRequest->user, null, [
                'client_id' => $clientInfo->id,
                'redirect_host' => $clientInfo->redirectHost,
                ...($pendingAuthorizationRequest->installation === null ? [] : ['install_id' => $pendingAuthorizationRequest->installation->installId]),
            ]);
        });
        $this->pendingAuthorizationRequests->consume($request);

        $this->events->dispatch(new McpConsentDeniedEvent(
            clientId: $clientInfo->id,
            userIdentifier: PassportUserIdentifier::pseudonym(PassportUserIdentifier::of($pendingAuthorizationRequest->user)),
            installId: $pendingAuthorizationRequest->installation?->installId,
        ));

        // League's AuthorizationRequest starts unapproved, so completing it
        // now answers access_denied.
    }
}
