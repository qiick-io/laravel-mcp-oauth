<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

use Illuminate\Contracts\Auth\Authenticatable;
use Laravel\Passport\Client;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * The pending authorization request a consent form was posted for, the
 * signed-in user it belongs to, its client re-read as active and unblocked,
 * and what the rendered page showed: the consent text version, the locale
 * and the resource. The decision and its evidence carry those, never values
 * read again on submit.
 *
 * @internal
 */
final readonly class PendingAuthorizationRequestData
{
    private SensitiveParameterValue $authorizationRequest;

    /**
     * @param  array<string, string>  $resourceScopes
     * @param  list<string>  $requestedProductScopes
     * @param  list<string>  $renderedSensitiveScopes
     */
    public function __construct(
        #[SensitiveParameter] AuthorizationRequestInterface $authorizationRequest,
        public Client $client,
        public Authenticatable $user,
        public ?string $renderedConsentVersion,
        public string $renderedLocale,
        public string $renderedResource,
        public array $resourceScopes = [],
        public ?GrantInstallationData $installation = null,
        public array $requestedProductScopes = [],
        public array $renderedSensitiveScopes = [],
    ) {
        $this->authorizationRequest = new SensitiveParameterValue($authorizationRequest);
    }

    public function authorizationRequest(): AuthorizationRequestInterface
    {
        /** @var AuthorizationRequestInterface $authorizationRequest */
        $authorizationRequest = $this->authorizationRequest->getValue();

        return $authorizationRequest;
    }
}
