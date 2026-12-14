<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Testing;

use Qiick\McpOAuth\Contracts\ClientMetadataDocumentSwitchContract;

/**
 * Supplies the product's CIMD setting without an instance settings store.
 *
 * @api
 */
final readonly class FakeClientMetadataDocumentSwitch implements ClientMetadataDocumentSwitchContract
{
    public function __construct(private bool $isEnabled = true) {}

    public function isEnabled(): bool
    {
        return $this->isEnabled;
    }
}
