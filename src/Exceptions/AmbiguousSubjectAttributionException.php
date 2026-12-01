<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Exceptions;

use LogicException;

/**
 * Thrown by McpOAuthExporter and McpOAuthEraser before they touch anything
 * when the Passport setup does not tie a user key to one person: the package
 * refuses rather than guess whose credentials they are. `mcp-oauth:check`
 * prints the same problems with their fix.
 *
 * @api
 */
final class AmbiguousSubjectAttributionException extends LogicException
{
    /** @param list<string> $problems */
    public static function because(array $problems): self
    {
        return new self('MCP OAuth cannot attribute Passport credentials to one person: '.implode(' ', $problems));
    }
}
