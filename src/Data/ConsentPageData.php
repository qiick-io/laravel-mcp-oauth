<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

use SensitiveParameter;
use SensitiveParameterValue;

/**
 * Prop shape the default ConsentViewContract renders for the authorize page.
 *
 * @api
 *
 * @property-read string $authToken
 */
final readonly class ConsentPageData
{
    private SensitiveParameterValue $authToken;

    /**
     * @param  list<array{key: string, label: string, value: string}>  $advanced  the Advanced section's rows, closed by default
     * @param  array{id: string, name: string, redirectHost: string, isNameSelfAsserted: bool, isRedirectLoopback: bool, metadataDocumentHost?: string, operatorName?: string}  $client
     * @param  array<string, string>  $resourceScopes  RFC 8707 audiences and their wire scopes to show before approval
     * @param  list<string>  $requestedProductScopes  explicit levels chosen by the client, before the user narrows them
     */
    public function __construct(
        public array $client,
        #[SensitiveParameter] string $authToken,
        public ConsentOptionsData $options,
        public array $advanced = [],
        public array $resourceScopes = [],
        public bool $isInstallationPairing = false,
        public array $requestedProductScopes = [],
        public bool $isApprovalStepUpRequired = false,
    ) {
        $this->authToken = new SensitiveParameterValue($authToken);
    }

    public function __get(string $name): mixed
    {
        if ($name !== 'authToken') {
            trigger_error('Undefined property: '.self::class.'::$'.$name, E_USER_WARNING);

            return null;
        }

        return $this->authToken->getValue();
    }

    public function __isset(string $name): bool
    {
        return $name === 'authToken';
    }
}
