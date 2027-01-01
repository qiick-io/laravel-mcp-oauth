<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Container\Container;
use Illuminate\Http\Request;
use Laravel\Passport\Client;
use Laravel\Passport\Scope;
use LogicException;
use Qiick\McpOAuth\Contracts\ConsentProviderContract;
use Qiick\McpOAuth\Contracts\ConsentStepUpContract;
use Qiick\McpOAuth\Contracts\ConsentViewContract;
use Qiick\McpOAuth\Data\ClientInfoData;
use Qiick\McpOAuth\Data\ConsentOptionsData;
use Qiick\McpOAuth\Data\ConsentPageData;
use Qiick\McpOAuth\Data\GrantInstallationData;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\RedirectUriGuard;
use SensitiveParameter;
use Symfony\Component\HttpFoundation\Response;

/**
 * Builds the consent page from Passport's authorization view parameters and
 * hands it to the product's {@see ConsentViewContract}.
 *
 * The client name is the client's own claim, so the page always carries the
 * host the grant returns to: the request's `redirect_uri` (already checked by
 * ValidateAuthorizationRequestMiddleware), or the client's only URI.
 * ConsentProviderContract and ConsentViewContract are resolved per render, so a product that
 * has not bound them yet still boots while OAuth is off.
 *
 * What the page shows (consent text version, locale, resource) is stored with
 * the pending request in the application cache, tied to Passport's `authToken`,
 * so approve and deny record the page the user saw (PendingAuthorizationRequestService).
 *
 * @internal
 */
final class ConsentPageService
{
    public function __construct(
        private readonly Container $container,
        private readonly RedirectUriGuard $redirectUriGuard,
        private readonly McpOAuthServer $mcpOAuthServer,
    ) {}

    /**
     * @param  array{request: Request, user: Authenticatable, client: Client, scopes: list<Scope>, authToken: string}  $parameters
     *
     * @throws LogicException when the version or the locale would not fit its consent record column
     */
    public function render(#[SensitiveParameter] array $parameters): Response
    {
        $request = $parameters['request'];
        $redirectUri = $request->query('redirect_uri');
        /** @var list<string> $requestedProductScopes captured by the authorization middleware */
        $requestedProductScopes = $request->attributes->get(ClientInfoData::REQUESTED_PRODUCT_SCOPES_ATTRIBUTE, []);
        $clientInfo = $this->clientInfo($parameters['client'], is_string($redirectUri) ? $redirectUri : null);
        $metadataDocumentHost = $clientInfo->registrationSource === 'cimd' && $clientInfo->metadataDocumentUrl !== null
            ? $this->redirectUriGuard->displayHostOf($clientInfo->metadataDocumentUrl)
            : '';

        $consentOptions = $this->options($request, $parameters['user'], $clientInfo);
        // Resolve unknown tokens once, while the full vocabulary is available.
        // Approval must retain this ceiling even if supported levels change.
        $requestedProductScopes = array_values(array_intersect($requestedProductScopes, array_column($consentOptions->scopes, 'value')));
        $consentOptions = $consentOptions->limitScopesTo($requestedProductScopes);
        /** @var array<string, string> $resourceScopes validated by the authorization middleware */
        $resourceScopes = $request->attributes->get(ResourceIndicatorsService::REQUEST_ATTRIBUTE, []);
        $installation = $request->attributes->get(GrantInstallationData::REQUEST_ATTRIBUTE);
        $resource = array_key_first($resourceScopes) ?? $this->mcpOAuthServer->resourceIdentifier();
        $locale = app()->getLocale();

        // The oauth_consent_records columns: string(32) and string(16).
        if ($consentOptions->consentVersion !== null && mb_strlen($consentOptions->consentVersion) > 32) {
            throw new LogicException('The consent version must be at most 32 characters.');
        }

        if (mb_strlen($locale) > 16) {
            throw new LogicException('The application locale must be at most 16 characters to be recorded with consent.');
        }

        $renderedConsent = [
            'authToken' => $parameters['authToken'],
            'consentVersion' => $consentOptions->consentVersion,
            'locale' => $locale,
            'resource' => $resource,
            'requestedProductScopes' => $requestedProductScopes,
            'sensitiveScopes' => $consentOptions->sensitiveScopes(),
        ];

        if ($resourceScopes !== []) {
            $renderedConsent['resourceScopes'] = $resourceScopes;
        }

        if ($installation instanceof GrantInstallationData) {
            $renderedConsent['installation'] = ['installId' => $installation->installId, 'keyThumbprint' => $installation->keyThumbprint];
        }

        $this->container->make(PendingAuthorizationRequestService::class)->remember($request, $parameters['user'], $renderedConsent);

        $consentPage = new ConsentPageData(
            client: [
                'id' => $clientInfo->id,
                'name' => $clientInfo->name,
                'redirectHost' => $clientInfo->redirectHost,
                'isNameSelfAsserted' => $clientInfo->isNameSelfAsserted,
                'isRedirectLoopback' => $clientInfo->isRedirectLoopback,
                ...($metadataDocumentHost === '' ? [] : ['metadataDocumentHost' => $metadataDocumentHost]),
                ...($clientInfo->operatorName === null ? [] : ['operatorName' => $clientInfo->operatorName]),
            ],
            authToken: $parameters['authToken'],
            options: $consentOptions,
            advanced: self::advancedRows(
                $clientInfo,
                $resourceScopes === [] ? $resource : implode(', ', array_keys($resourceScopes)),
                is_string($redirectUri) ? $redirectUri : $clientInfo->redirectUris[0],
            ),
            resourceScopes: $resourceScopes,
            isInstallationPairing: $installation instanceof GrantInstallationData,
            requestedProductScopes: $requestedProductScopes,
            isApprovalStepUpRequired: $this->container->bound(ConsentStepUpContract::class),
        );

        return $this->container->make(ConsentViewContract::class)->render($parameters, $consentPage);
    }

    /**
     * Recompute grantability against the recognized request saved at render.
     */
    public function options(#[SensitiveParameter] Request $request, Authenticatable $user, ClientInfoData $client): ConsentOptionsData
    {
        $options = $this->container->make(ConsentProviderContract::class)->options($request, $user, $client);

        return $options->limitScopesTo($client->requestedProductScopes);
    }

    /**
     * @param  string|null  $redirectUri  the request's validated URI; null uses the client's first
     * @param  list<string>  $requestedProductScopes
     */
    public function clientInfo(Client $client, ?string $redirectUri, array $requestedProductScopes = []): ClientInfoData
    {
        // Passport casts redirect_uris to a list of strings; DCR stores at least one.
        /** @var non-empty-list<string> $registeredRedirectUris */
        $registeredRedirectUris = $client->getAttribute('redirect_uris');
        /** @var string $clientId Passport client ids are UUID strings */
        $clientId = $client->getKey();
        /** @var string $clientName */
        $clientName = $client->getAttribute('name');

        // Only package clients reach consent (ValidateAuthorizationRequestMiddleware), so the row exists.
        /** @var array{registration_source: string, client_uri: ?string, logo_uri: ?string, policy_uri: ?string, tos_uri: ?string, contacts: ?list<string>, software_id: ?string, software_version: ?string, metadata_document_url: ?string} $registered */
        $registered = OAuthClientMetadata::query()->where('client_id', $clientId)->firstOrFail()->only([
            'registration_source', 'client_uri', 'logo_uri', 'policy_uri', 'tos_uri',
            'contacts', 'software_id', 'software_version', 'metadata_document_url',
        ]);
        $operator = $registered['registration_source'] === 'companion' && $registered['metadata_document_url'] !== null
            ? $this->mcpOAuthServer->companionClientFor($registered['metadata_document_url'])?->operatorName
            : null;

        return new ClientInfoData(
            id: $clientId,
            name: $clientName,
            redirectHost: $this->redirectUriGuard->displayHostOf($redirectUri ?? $registeredRedirectUris[0]),
            redirectUris: $registeredRedirectUris,
            registrationSource: $registered['registration_source'],
            clientUri: $registered['client_uri'],
            logoUri: $registered['logo_uri'],
            policyUri: $registered['policy_uri'],
            tosUri: $registered['tos_uri'],
            contacts: $registered['contacts'] ?? [],
            softwareId: $registered['software_id'],
            softwareVersion: $registered['software_version'],
            metadataDocumentUrl: $registered['metadata_document_url'],
            // The callback this approval returns to, not the whole registration:
            // a client with an https and a loopback callback still warns.
            isRedirectLoopback: $this->redirectUriGuard->isLoopbackRedirectUri($redirectUri ?? $registeredRedirectUris[0]),
            isNameSelfAsserted: $operator === null,
            operatorName: $operator,
            requestedProductScopes: $requestedProductScopes,
        );
    }

    /**
     * The page's Advanced section (closed by default):
     * the resource and the callback this approval returns to, then what the
     * client registered, each row only when it has a value.
     *
     * @return list<array{key: string, label: string, value: string}>
     */
    private static function advancedRows(ClientInfoData $clientInfo, string $resource, string $returnUri): array
    {
        $software = trim(($clientInfo->softwareId ?? '').' '.($clientInfo->softwareVersion ?? ''));
        $rows = [
            'client_id' => ['Client ID', $clientInfo->metadataDocumentUrl ?? $clientInfo->id],
            'registered_through' => ['Registered through', $clientInfo->registrationSource],
            'resource' => ['Resource', $resource],
            'returns_to' => ['Returns to', $returnUri],
            'callbacks' => ['Callbacks', implode(', ', $clientInfo->redirectUris)],
            'website' => ['Website', $clientInfo->clientUri],
            'terms' => ['Terms', $clientInfo->tosUri],
            'privacy_policy' => ['Privacy policy', $clientInfo->policyUri],
            'contacts' => ['Contacts', implode(', ', $clientInfo->contacts)],
            'software' => ['Software', $software],
        ];

        $advancedRows = [];

        foreach ($rows as $key => [$label, $value]) {
            if ($value !== null && $value !== '') {
                $advancedRows[] = ['key' => $key, 'label' => $label, 'value' => $value];
            }
        }

        return $advancedRows;
    }
}
