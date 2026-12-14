<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Console\Commands;

use Illuminate\Console\Command;
use Qiick\McpOAuth\Actions\RevokeCimdClientsAction;
use Qiick\McpOAuth\McpOAuthServer;

/**
 * Retires credentials for fetched CIMD registrations during an incident.
 *
 * @internal
 */
final class RevokeCimdClientsCommand extends Command
{
    protected $signature = 'mcp-oauth:revoke-cimd-clients';

    protected $description = 'Revoke credentials for all fetched CIMD clients';

    public function handle(McpOAuthServer $server, RevokeCimdClientsAction $revokeClients): int
    {
        if ($server->supportsClientIdMetadataDocuments()) {
            $this->error('Switch CIMD off in the product admin settings before revoking its credentials.');

            return self::FAILURE;
        }

        $processedClientCount = $revokeClients->execute();
        $this->info("Processed credential revocation for {$processedClientCount} CIMD clients.");

        return self::SUCCESS;
    }
}
