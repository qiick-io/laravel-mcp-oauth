<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Exceptions;

use RuntimeException;
use SensitiveParameter;
use Throwable;

/**
 * Reports an OAuth failure without the original message, request arguments or exception chain.
 *
 * @internal
 */
final class OAuthDiagnosticException extends RuntimeException
{
    public function __construct(string $stage, #[SensitiveParameter] Throwable $failure)
    {
        parent::__construct('MCP OAuth '.$stage.' failed ('.$failure::class.').');
    }
}
