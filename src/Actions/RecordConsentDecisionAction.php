<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Context;
use Illuminate\Support\Str;
use LogicException;
use Qiick\McpOAuth\Contracts\GrantCeilingContract;
use Qiick\McpOAuth\Data\ClientInfoData;
use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Data\PendingAuthorizationRequestData;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\RedirectUriGuard;
use Qiick\McpOAuth\Services\GrantBindingsService;

/**
 * Writes one append-only `oauth_consent_records` row per consent decision,
 * approved or denied: a denial leaves evidence too, so a refused
 * phishing attempt can be traced. An approval keeps `retention_until` null while its grant is
 * active; a denial is kept `revoked_retention_days` (90) from now.
 * The IP address and user agent are personal data, purged with the row.
 * `correlation_id` holds the fleet request id when the product sets one.
 *
 * @internal
 */
final class RecordConsentDecisionAction
{
    public function __construct(
        private readonly RedirectUriGuard $redirectUriGuard,
        private readonly ConfigRepository $config,
        private readonly GrantCeilingContract $grantCeilings,
        private readonly GrantBindingsService $grantBindings,
    ) {}

    /**
     * @param  ClientInfoData  $clientInfo  the client as the consent page showed it
     * @param  ConsentDecisionData|null  $decision  null for a denial
     * @param  GrantRecordData|null  $grant  the new grant of an approval
     */
    public function execute(
        Request $request,
        PendingAuthorizationRequestData $pendingAuthorizationRequest,
        string $redirectUri,
        ClientInfoData $clientInfo,
        ?ConsentDecisionData $decision,
        ?GrantRecordData $grant,
        ?string $approvedPrincipalId = null,
    ): OAuthConsentRecord {
        $authorizationRequest = $pendingAuthorizationRequest->authorizationRequest();
        $isDenied = $decision === null;
        $userAgent = $request->userAgent();
        // The width of oauth_consent_records.user_agent, cut on a UTF-8 boundary.
        $userAgentMaxBytes = 512;
        $userIdentifier = PassportUserIdentifier::of($pendingAuthorizationRequest->user);
        $organisationId = $isDenied
            ? $this->grantCeilings->organisationForDenial($request, $pendingAuthorizationRequest->user)
            : $decision->organisationId;

        if ($organisationId !== null && (! Str::isUuid($organisationId) || strtolower($organisationId) !== $organisationId)) {
            throw new LogicException('Consent attribution requires a lowercase organisation UUID.');
        }

        return OAuthConsentRecord::query()->create([
            'client_id' => $authorizationRequest->getClient()->getIdentifier(),
            'user_identifier' => $userIdentifier,
            'grant_id' => $grant?->id,
            'organisation_id' => $organisationId,
            'principal_id' => $approvedPrincipalId ?? $this->grantBindings->principalId($userIdentifier, $organisationId),
            'decision' => $isDenied ? 'denied' : 'approved',
            'redirect_uri' => $redirectUri,
            'redirect_host' => $this->redirectUriGuard->displayHostOf($redirectUri),
            // The client as the page showed it; approval refuses a name changed since rendering.
            'client_name' => $clientInfo->name,
            'metadata_document_host' => $clientInfo->registrationSource === 'cimd' && $clientInfo->metadataDocumentUrl !== null
                ? $this->redirectUriGuard->displayHostOf($clientInfo->metadataDocumentUrl)
                : null,
            'resource' => $pendingAuthorizationRequest->renderedResource,
            'resource_scopes' => $pendingAuthorizationRequest->resourceScopes !== [] ? $pendingAuthorizationRequest->resourceScopes : null,
            // League scope entities JSON-serialise to their identifier.
            'requested_scopes' => array_merge($authorizationRequest->getScopes(), $pendingAuthorizationRequest->requestedProductScopes),
            'granted_scopes' => $decision?->scopes,
            'role' => $decision?->role,
            'resources' => $decision?->resources,
            'all_resources' => $decision !== null && $decision->hasAllResources,
            'attributes' => $decision?->attributes,
            ...($decision === null || $decision->sensitiveScopes === [] ? [] : ['metadata' => ['sensitive_scopes' => $decision->sensitiveScopes]]),
            // What the rendered page showed, for an approval and a denial alike.
            'consent_version' => $pendingAuthorizationRequest->renderedConsentVersion,
            'locale' => $pendingAuthorizationRequest->renderedLocale,
            'ip_address' => $request->ip(),
            'user_agent' => $userAgent === null ? null : mb_strcut(mb_scrub($userAgent, 'UTF-8'), 0, $userAgentMaxBytes, 'UTF-8'),
            'correlation_id' => self::requestId(),
            'retention_until' => $isDenied
                ? now('UTC')->addDays(BoundedPositiveInt::require(
                    $this->config->get('mcp-oauth.revoked_retention_days'),
                    'revoked_retention_days',
                    BoundedPositiveInt::REVOKED_RETENTION_DAYS_MAX,
                ))
                : null,
        ]);
    }

    /**
     * The request id of qiick/laravel-http-basics (the fleet `request_id`
     * context key), or null. An id longer than the 128-character column is
     * left out rather than cut, so a stored id always joins the logs exactly.
     */
    private static function requestId(): ?string
    {
        $requestId = Context::get('request_id');
        $requestIdMaxLength = 128;

        return is_string($requestId) && $requestId !== '' && strlen($requestId) <= $requestIdMaxLength ? $requestId : null;
    }
}
