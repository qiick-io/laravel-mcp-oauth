<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

/**
 * Optional product adapter for the instance administrator's CIMD setting.
 * The package reads it at runtime, including for previously fetched clients.
 *
 * @api
 */
interface ClientMetadataDocumentSwitchContract
{
    /** Return true when the setting is unset and false if its store cannot be read. */
    public function isEnabled(): bool;
}
