<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Qiick\McpOAuth\Actions\RevokeConnectedAppAction;
use Qiick\McpOAuth\Services\OAuthExceptionReportService;
use Qiick\McpOAuth\Services\PendingRevocationsService;
use Throwable;

/**
 * Completes the Connected apps revokes whose request failed or stopped: once an operation's lease
 * ran out, it claims the operation and revokes the grant if it is still active, or finishes the
 * bookkeeping and records the one entry if the operation's own grant write committed
 * (PendingRevocationsService explains how it tells). The package schedules it every five minutes
 * with the retention jobs.
 *
 * @internal
 */
final class CompleteRevocationsCommand extends Command
{
    protected $signature = 'mcp-oauth:complete-revocations';

    protected $description = 'Complete the Connected apps revokes whose request failed or stopped';

    public function handle(RevokeConnectedAppAction $revokeConnectedApp, ExceptionHandler $exceptions): int
    {
        $completedCount = 0;
        $failedCount = 0;

        foreach (PendingRevocationsService::expired() as $operation) {
            try {
                if ($revokeConnectedApp->completeExpired($operation->id, $operation->client_id, $operation->grant_id)) {
                    $completedCount++;
                }
            } catch (Throwable $exception) {
                $exceptions->report(OAuthExceptionReportService::forReporting('pending revocation', $exception));
                $failedCount++;
            }
        }

        $this->info("Completed {$completedCount} revocations.");

        if ($failedCount > 0) {
            $this->error("{$failedCount} revocations failed again and stay pending.");

            return self::FAILURE;
        }

        return self::SUCCESS;
    }
}
