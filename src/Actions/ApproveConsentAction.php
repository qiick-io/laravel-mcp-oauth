<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use DateInterval;
use DateTimeZone;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\SQLiteConnection;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use Laravel\Passport\Passport;
use LogicException;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\ConsentProviderContract;
use Qiick\McpOAuth\Contracts\GrantCeilingContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Contracts\InstallationGrantStoreContract;
use Qiick\McpOAuth\Data\ClientInfoData;
use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Data\PendingAuthorizationRequestData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpConsentApprovedEvent;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Services\AuthorizationResponseService;
use Qiick\McpOAuth\Services\ConsentDecisionService;
use Qiick\McpOAuth\Services\ConsentPageService;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\InstallationGrantLifetimeService;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\ConflictHttpException;

/**
 * The signed-in user approved the client on the consent screen. The request
 * is passed through because the product's ConsentProviderContract reads it
 * (session, tenant) to decide what the user may grant:
 *
 * 1. `canGrant` false is a 403 (the client was re-read by
 *    PendingAuthorizationRequestService);
 * 2. a consent text version other than the rendered page's is a 409: the
 *    user must see the current text before it is recorded as accepted;
 * 3. the posted choices become a ConsentDecisionData judged against the offered
 *    options, then by ConsentProviderContract::validate();
 * 4. in one transaction, holding the client's metadata row lock (a client
 *    pruned meanwhile is refused): GrantStoreContract::replace() (the earlier grant is revoked
 *    by the product), the earlier auth codes, access tokens and refresh tokens
 *    are revoked, the consent record is written, and the client
 *    is marked authorised the first time (`first_authorized_at`, which
 *    keeps mcp-oauth:prune-unused-clients off it after the grant is purged).
 *    Passport issues the code before this transaction releases the lock;
 * 5. McpConsentApprovedEvent is dispatched after the commit and the redirect
 *    is returned to the caller.
 *
 * For installation grants, replacement and credential revocation are scoped
 * to the exact installation and organisation. The code carries that binding
 * when Passport persists it.
 *
 * @internal
 */
final class ApproveConsentAction
{
    public function __construct(
        private readonly ConsentPageService $consentPages,
        private readonly ConsentDecisionService $consentDecisions,
        private readonly ConsentProviderContract $consentProvider,
        private readonly GrantStoreContract $grantStore,
        private readonly RecordConsentDecisionAction $recordConsentDecision,
        private readonly RevokeGrantTokensAction $revokeGrantTokens,
        private readonly ConnectionInterface $database,
        private readonly Dispatcher $events,
        private readonly AuditLoggerContract $auditLogger,
        private readonly GrantCeilingContract $grantCeilings,
        private readonly GrantBindingsService $grantBindings,
        private readonly ConfigRepository $config,
        private readonly AuthorizationResponseService $authorizationResponses,
    ) {}

    /**
     * @throws AccessDeniedHttpException when the user may not grant anything
     * @throws ConflictHttpException when the consent text changed after the page was rendered
     */
    public function execute(Request $request, PendingAuthorizationRequestData $pendingAuthorizationRequest): Response
    {
        $user = $pendingAuthorizationRequest->user;
        $authorizationRequest = $pendingAuthorizationRequest->authorizationRequest;
        $clientInfo = $this->consentPages->clientInfo($pendingAuthorizationRequest->client, $authorizationRequest->getRedirectUri());
        $consentOptions = $this->consentProvider->options($request, $user, $clientInfo);

        if (! $consentOptions->canGrant) {
            throw new AccessDeniedHttpException('You may not grant access to this client.');
        }

        if ($consentOptions->consentVersion !== $pendingAuthorizationRequest->renderedConsentVersion) {
            throw new ConflictHttpException('The consent text changed after this page was shown. Start the authorization again.');
        }

        $redirectUri = $authorizationRequest->getRedirectUri() ?? $clientInfo->redirectUris[0];
        $userIdentifier = PassportUserIdentifier::of($user);
        $decision = $this->consentDecisions->fromRequest($request, $consentOptions, $pendingAuthorizationRequest, $clientInfo->id, $userIdentifier, $redirectUri);

        $this->consentProvider->validate($request, $user, $decision);

        $connection = OAuthClientMetadata::query()->getConnection();

        if ($connection !== $this->database || $connection !== Passport::token()->getConnection()
            || $connection !== Passport::authCode()->getConnection() || $connection !== Passport::refreshToken()->getConnection()) {
            throw new LogicException('OAuth approval requires consent, Passport and Access to share a database connection.');
        }

        // Keep the metadata row locked through code issuance. Re-consent must
        // see the earlier code when it retires that grant and its credentials.
        /** @var array{GrantRecordData, Response} $approval Laravel 12 types transaction() as mixed */
        $approval = $connection->transaction(function () use ($request, $pendingAuthorizationRequest, $redirectUri, $decision, $clientInfo, $userIdentifier, $authorizationRequest): array {
            $grant = $this->persistApproval($request, $pendingAuthorizationRequest, $redirectUri, $decision, $clientInfo, $userIdentifier);
            $request->attributes->set(GrantRecordData::APPROVED_GRANT_ATTRIBUTE, $grant);
            $authorizationRequest->setAuthorizationApproved(true);
            $response = $this->authorizationResponses->complete($request, $authorizationRequest);

            $this->auditLogger->record('oauth_consent_approved', $pendingAuthorizationRequest->user, $grant->id, [
                'client_id' => $clientInfo->id,
                'redirect_host' => $clientInfo->redirectHost,
                'scopes' => $decision->scopes,
                'resources' => $decision->resources,
                ...($grant->installation === null ? [] : ['install_id' => $grant->installation->installId]),
            ]);

            return [$grant, $response];
        });
        [$grant, $response] = $approval;

        $this->events->dispatch(new McpConsentApprovedEvent(
            clientId: $clientInfo->id,
            userIdentifier: $userIdentifier,
            grantId: $grant->id,
            redirectHost: $clientInfo->redirectHost,
            scopes: $decision->scopes,
            resources: $decision->resources,
            resource: $decision->resource,
            resourceScopes: $decision->resourceScopes,
            installId: $grant->installation?->installId,
        ));

        return $response;
    }

    /**
     * Inside the approval transaction: refuses a client pruned meanwhile,
     * replaces the grant, revokes the earlier credentials, records the consent
     * and marks the client authorised.
     *
     * @throws AccessDeniedHttpException when the client is no longer registered
     * @throws LogicException when the product's GrantStoreContract drops the approved resource scopes
     */
    private function persistApproval(
        Request $request,
        PendingAuthorizationRequestData $pendingAuthorizationRequest,
        string $redirectUri,
        ConsentDecisionData $decision,
        ClientInfoData $clientInfo,
        string $userIdentifier,
    ): GrantRecordData {
        $metadata = OAuthClientMetadata::query()->where('client_id', $clientInfo->id);

        if ($metadata->getConnection() instanceof SQLiteConnection) {
            // SQLite ignores FOR UPDATE. Acquire its write lock before reading,
            // so two deferred transactions cannot both read then try to upgrade.
            (clone $metadata)->where('has_per_install_grants', true)->toBase()->update(['has_per_install_grants' => true]);
        }

        $registeredClient = $metadata->lockForUpdate()->first();

        if ($registeredClient === null) {
            throw new AccessDeniedHttpException('This client is no longer registered.');
        }

        $clientOrganisation = $registeredClient->getAttribute('organisation_id');

        if ($clientOrganisation !== null && $clientOrganisation !== $decision->organisationId) {
            throw new AccessDeniedHttpException('This client belongs to another organisation.');
        }

        $principalId = $this->grantBindings->principalId($userIdentifier, $decision->organisationId);

        if ($principalId === null) {
            throw new AccessDeniedHttpException('You have no active principal in this organisation.');
        }

        $ceilingPrincipalId = $this->grantCeilings->issue($decision, $principalId);

        if (! $this->grantBindings->hasLiveCeiling($ceilingPrincipalId, $principalId, $decision->organisationId)) {
            throw new AccessDeniedHttpException('The approved grant has no usable credential ceiling.');
        }

        if (! $this->grantCeilings->isCeilingForDecision($decision, $ceilingPrincipalId)) {
            throw new AccessDeniedHttpException('The credential ceiling does not match the approved choices.');
        }

        $grant = $decision->installation === null ? $this->grantStore->replace($decision) : $this->replaceInstallation($decision);

        if (! Str::isUuid($grant->id) || strtolower($grant->id) !== $grant->id || $grant->isRevoked
            || $grant->clientId !== $decision->clientId || $grant->userIdentifier !== $decision->userIdentifier) {
            throw new LogicException('The GrantStoreContract must return the new grant for the approved client and user.');
        }

        if ($decision->resourceScopes !== []) {
            // JSON storage can reorder object keys. Compare the pairs
            // strictly without imposing the browser's iteration order.
            $approvedResourceScopes = $decision->resourceScopes;
            $storedResourceScopes = $grant->resourceScopes;
            ksort($approvedResourceScopes);
            ksort($storedResourceScopes);

            if ($storedResourceScopes !== $approvedResourceScopes) {
                throw new LogicException('The GrantStoreContract must preserve the approved resource scopes.');
            }
        }

        $this->storeBinding($decision, $grant, $principalId, $ceilingPrincipalId);
        $this->recordConsentDecision->execute($request, $pendingAuthorizationRequest, $redirectUri, $decision, $grant, $principalId);
        OAuthClientMetadata::query()
            ->where('client_id', $clientInfo->id)
            ->whereNull('first_authorized_at')
            ->update(['first_authorized_at' => now('UTC')]);

        return $grant;
    }

    private function replaceInstallation(ConsentDecisionData $decision): GrantRecordData
    {
        $installation = $decision->installation;

        if ($installation === null || ! OAuthClientMetadata::isPerInstallClient($decision->clientId)) {
            throw new AccessDeniedHttpException('This client can no longer authorize an installation.');
        }

        if (! $this->grantStore instanceof InstallationGrantStoreContract) {
            throw new LogicException('Per-install grants require InstallationGrantStoreContract.');
        }

        $replacement = $this->grantStore->replaceForInstallation($decision);
        $grant = $replacement->grant;

        if ($grant->isRevoked || $grant->clientId !== $decision->clientId || $grant->userIdentifier !== $decision->userIdentifier
            || $grant->authorizedAt === null || $grant->installation === null
            || ! $grant->installation->hasSameAccountAs($installation)
            || $grant->installation->keyThumbprint !== $installation->keyThumbprint) {
            throw new LogicException('The GrantStoreContract must preserve the authorized installation and consent time.');
        }

        $priorGrant = $replacement->previousGrant;

        if ($priorGrant !== null) {
            if ($priorGrant->id === $grant->id || $priorGrant->clientId !== $decision->clientId || $priorGrant->userIdentifier !== $decision->userIdentifier
                || $priorGrant->installation === null || ! $priorGrant->installation->hasSameAccountAs($installation)) {
                throw new LogicException('The GrantStoreContract must return the distinct previous grant for this account.');
            }

            $this->revokeGrantTokens->execute($priorGrant, RevocationReasonEnum::Reconsent);
        }

        return $grant;
    }

    private function storeBinding(ConsentDecisionData $decision, GrantRecordData $grant, string $principalId, string $ceilingPrincipalId): void
    {
        $bindings = GrantBindingsService::query();

        if ($decision->installation === null) {
            // The product replaces within this principal's boundary. Other tenants
            // and other users of a global client keep their independent grants.
            $previousGrantIds = (clone $bindings)->where('client_id', $grant->clientId)->where('principal_id', $principalId)
                ->whereNull('revoked_at')->pluck('grant_id');

            foreach ($previousGrantIds as $previousGrantId) {
                /** @var string $previousGrantId */
                $previousGrant = $this->grantStore->find($previousGrantId);

                if ($previousGrant !== null) {
                    $this->revokeGrantTokens->execute($previousGrant, RevocationReasonEnum::Reconsent);
                }
            }

            GrantBindingsService::retire((clone $bindings)->whereIn('grant_id', $previousGrantIds), RevocationReasonEnum::Reconsent);
        }

        $approvedAt = Date::now('UTC');
        $bindings->insert([
            'grant_id' => $grant->id,
            'client_id' => $grant->clientId,
            'user_identifier' => $grant->userIdentifier,
            'passport_binding_key' => (string) $this->grantStore->bindingKey($grant),
            'organisation_id' => $decision->organisationId,
            'principal_id' => $principalId,
            'ceiling_principal_id' => $ceilingPrincipalId,
            'expires_at' => $grant->installation === null ? null : $grant->authorizedAt?->setTimezone(new DateTimeZone('UTC'))
                ->add(new DateInterval('P'.InstallationGrantLifetimeService::maximumAgeDays($this->config).'D')),
            'created_at' => $approvedAt,
            'updated_at' => $approvedAt,
        ]);
    }
}
