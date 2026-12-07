<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Console\Commands;

use Illuminate\Console\Command;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Services\ManagedSigningKeysService;
use Throwable;

/**
 * Rotates the managed issuer key from an operator shell without printing secrets.
 *
 * @internal
 */
final class RotateSigningKeysCommand extends Command
{
    protected $signature = 'mcp-oauth:rotate-keys';

    protected $description = 'Rotate the managed MCP OAuth signing key';

    public function handle(McpOAuthServer $server, ManagedSigningKeysService $keys): int
    {
        if ($server->passportKeySource() !== 'managed' || ! $server->hasPassportKeys()) {
            $this->error('Managed signing keys are unavailable. Run mcp-oauth:check for the active key source and status.');

            return self::FAILURE;
        }

        try {
            $keys->rotate();
        } catch (Throwable) {
            $this->error('The signing key could not be rotated. Verify storage and allow any previous rotation overlap to end.');

            return self::FAILURE;
        }

        $this->info('MCP OAuth signing key rotated. The previous public key remains available for existing access tokens.');

        return self::SUCCESS;
    }
}
