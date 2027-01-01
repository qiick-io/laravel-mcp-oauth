<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Closure;
use Illuminate\Contracts\Validation\Factory as ValidationFactory;
use Illuminate\Contracts\Validation\Validator;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Qiick\McpOAuth\Contracts\ConsentProviderContract;
use Qiick\McpOAuth\Data\ClientInfoData;
use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Data\ConsentOptionData;
use Qiick\McpOAuth\Data\ConsentOptionsData;
use Qiick\McpOAuth\Data\GrantInstallationData;
use Qiick\McpOAuth\Data\PendingAuthorizationRequestData;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use SensitiveParameter;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\ConflictHttpException;

/**
 * Turns the posted consent form into a {@see ConsentDecisionData}, judged against
 * the {@see ConsentOptionsData} the product offered for this user and client,
 * never against what the form claims:
 *
 * - `scopes[]`: at least one, each offered and grantable;
 * - `role`: required and grantable when roles are offered, refused otherwise;
 * - `resources[]` / `all_resources`: each offered and grantable; when the
 *   product requires a choice, an empty list counts only with an explicit
 *   `all_resources` (silence never means "all");
 * - `organisation`: with more than one organisation the user must pick a
 *   grantable UUID. With exactly one it is selected automatically. The grant
 *   records the immutable ID in `organisationId` and the audit attributes.
 *
 * The resource, consent text version and locale are those of the rendered
 * page, never read again on submit.
 *
 * The product's own checks run afterwards in ConsentProviderContract::validate().
 *
 * @internal
 */
final class ConsentDecisionService
{
    public function __construct(
        private readonly ValidationFactory $validationFactory,
        private readonly ConsentPageService $consentPages,
        private readonly ConsentProviderContract $consentProvider,
    ) {}

    /** Recheck the live product perimeter before approval or an access preview. */
    public function validate(#[SensitiveParameter] Request $request, PendingAuthorizationRequestData $pending, ClientInfoData $client): ConsentDecisionData
    {
        $options = $this->consentPages->options($request, $pending->user, $client);

        if (! $options->canGrant) {
            throw new AccessDeniedHttpException('You may not grant access to this client.');
        }

        if ($options->consentVersion !== $pending->renderedConsentVersion) {
            throw new ConflictHttpException('The consent text changed after this page was shown. Start the authorization again.');
        }

        if ($options->sensitiveScopes() !== $pending->renderedSensitiveScopes) {
            throw new ConflictHttpException('Sensitive scope choices changed after this page was shown. Start the authorization again.');
        }

        $decision = $this->fromRequest(
            $request, $options, $pending, $client->id, PassportUserIdentifier::of($pending->user),
            $pending->authorizationRequest()->getRedirectUri() ?? $client->redirectUris[0],
        );
        $this->consentProvider->validate($request, $pending->user, $decision);

        return $decision;
    }

    /**
     * @throws ValidationException 422 field errors
     */
    public function fromRequest(#[SensitiveParameter] Request $request, ConsentOptionsData $consentOptions, PendingAuthorizationRequestData $pendingAuthorizationRequest, string $clientId, string $userIdentifier, string $redirectUri): ConsentDecisionData
    {
        $organisations = $consentOptions->organisations;
        // Closure rules compare strictly against the grantable values, so they
        // also refuse anything that is not one of those strings.
        $validator = $this->validationFactory->make($request->all(), [
            'scopes' => ['required', 'list'],
            'scopes.*' => ['distinct', $this->mustBeGrantable($consentOptions->scopes)],
            'sensitive_scopes' => ['sometimes', 'list'],
            'sensitive_scopes.*' => ['required', 'string', 'distinct:strict'],
            'role' => $consentOptions->roles === [] ? ['prohibited'] : ['required', $this->mustBeGrantable($consentOptions->roles)],
            'resources' => ['nullable', 'list'],
            'resources.*' => ['distinct', $this->mustBeGrantable($consentOptions->resources)],
            'all_resources' => ['boolean'],
            'organisation' => match (count($organisations)) {
                0 => ['prohibited'],
                1 => ['nullable', $this->mustBeGrantable($organisations)],
                default => ['required', $this->mustBeGrantable($organisations)],
            },
        ]);

        $validator->after(function (Validator $afterValidator) use ($request, $consentOptions, $organisations): void {
            $hasChosenResources = ! empty($request->input('resources'));

            if ($consentOptions->isResourceSelectionRequired && ! $request->boolean('all_resources') && ! $hasChosenResources) {
                $afterValidator->errors()->add('resources', 'Select at least one resource, or explicitly allow every resource.');
            }

            if (count($organisations) === 1 && ! $organisations[0]->isGrantable) {
                $afterValidator->errors()->add('organisation', 'You cannot grant access for this organisation.');
            }
        });

        /** @var array{scopes: list<string>, sensitive_scopes?: list<string>, role?: string|null, resources?: list<string>|null, organisation?: string|null} $validated */
        $validated = $validator->validate();
        $sensitiveScopes = array_values(array_intersect($pendingAuthorizationRequest->renderedSensitiveScopes, $validated['scopes']));
        $optedIn = $validated['sensitive_scopes'] ?? [];
        sort($optedIn, SORT_STRING);

        if ($sensitiveScopes !== $optedIn) {
            throw ValidationException::withMessages(['sensitive_scopes' => 'Explicitly select every sensitive scope you want to grant.']);
        }

        $isAllResources = $request->boolean('all_resources');
        $organisation = count($organisations) === 1 ? $organisations[0]->value : ($validated['organisation'] ?? null);
        $organisationId = $organisation === null ? null : strtolower($organisation);

        if ($organisationId !== null && ! Str::isUuid($organisationId)) {
            throw ValidationException::withMessages(['organisation' => 'The organisation must have a UUID.']);
        }

        $pendingInstallation = $pendingAuthorizationRequest->installation;

        return new ConsentDecisionData(
            clientId: $clientId,
            userIdentifier: $userIdentifier,
            redirectUri: $redirectUri,
            scopes: $validated['scopes'],
            role: $validated['role'] ?? null,
            resources: $isAllResources ? [] : ($validated['resources'] ?? []),
            hasAllResources: $isAllResources,
            attributes: $organisationId === null ? [] : ['organisation' => $organisationId],
            // The request's resource was checked against the server's exactly (RFC 8707).
            resource: $pendingAuthorizationRequest->renderedResource,
            consentVersion: $pendingAuthorizationRequest->renderedConsentVersion,
            locale: $pendingAuthorizationRequest->renderedLocale,
            resourceScopes: $pendingAuthorizationRequest->resourceScopes,
            installation: $pendingInstallation === null
                ? null
                : new GrantInstallationData($pendingInstallation->installId, $pendingInstallation->keyThumbprint, $organisationId),
            organisationId: $organisationId,
            sensitiveScopes: $sensitiveScopes,
        );
    }

    /**
     * @param  list<ConsentOptionData>  $offeredOptions
     * @return Closure(string, mixed, Closure(string): mixed): void
     */
    private function mustBeGrantable(array $offeredOptions): Closure
    {
        $grantableValues = array_map(
            static fn (ConsentOptionData $consentOption): string => $consentOption->value,
            array_filter($offeredOptions, static fn (ConsentOptionData $consentOption): bool => $consentOption->isGrantable),
        );

        return static function (string $attribute, mixed $value, Closure $fail) use ($grantableValues): void {
            if (! in_array($value, $grantableValues, true)) {
                $fail('The selected :attribute was not offered or cannot be granted by you.');
            }
        };
    }
}
