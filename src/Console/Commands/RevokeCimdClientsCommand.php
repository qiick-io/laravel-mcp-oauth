<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Console\Commands;

use Illuminate\Console\Command;
use Qiick\McpOAuth\Actions\RevokeCimdClientsAction;

/**
 * Blocks fetched CIMD clients and revokes their credentials from an operator shell.
 *
 * @internal
 */
final class RevokeCimdClientsCommand extends Command
{
    protected $signature = 'mcp-oauth:revoke-cimd-clients';

    protected $description = 'Revoke all fetched CIMD clients and their credentials';

    public function handle(RevokeCimdClientsAction $revokeClients): int
    {
        $revokedClientCount = $revokeClients->execute();
        $this->info("Revoked {$revokedClientCount} CIMD clients.");

        return self::SUCCESS;
    }
}
