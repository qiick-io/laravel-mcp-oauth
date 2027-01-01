<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

use JsonSerializable;
use LogicException;
use SensitiveParameter;

/**
 * Prop shape the default ConsentViewContract renders for the authorize page.
 *
 * @api
 */
final readonly class ConsentPageData implements JsonSerializable
{
    /**
     * @param  list<array{key: string, label: string, value: string}>  $advanced  the Advanced section's rows, closed by default
     * @param  array{id: string, name: string, redirectHost: string, isNameSelfAsserted: bool, isRedirectLoopback: bool, metadataDocumentHost?: string, operatorName?: string}  $client
     * @param  array<string, string>  $resourceScopes  RFC 8707 audiences and their wire scopes to show before approval
     * @param  list<string>  $requestedProductScopes  explicit levels chosen by the client, before the user narrows them
     */
    public function __construct(
        public array $client,
        #[SensitiveParameter] public string $authToken,
        public ConsentOptionsData $options,
        public array $advanced = [],
        public array $resourceScopes = [],
        public bool $isInstallationPairing = false,
        public array $requestedProductScopes = [],
        public bool $isApprovalStepUpRequired = false,
    ) {}

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return $this->jsonSerialize();
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array
    {
        return [
            'client' => $this->client,
            'options' => $this->options,
            'advanced' => $this->advanced,
            'resourceScopes' => $this->resourceScopes,
            'isInstallationPairing' => $this->isInstallationPairing,
            'requestedProductScopes' => $this->requestedProductScopes,
            'isApprovalStepUpRequired' => $this->isApprovalStepUpRequired,
        ];
    }

    /** @throws LogicException A live consent form token must only be sent by its view. */
    public function __serialize(): never
    {
        throw new LogicException('A live consent page cannot be serialized.');
    }
}
