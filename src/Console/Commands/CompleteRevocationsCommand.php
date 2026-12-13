<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Support\Facades\Date;
use Qiick\McpOAuth\Actions\RevokeConnectedAppAction;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Services\PendingRevocationsService;
use Throwable;

/**
 * Completes the Connected apps revokes whose grant a GrantStoreContract committed on its own while
 * the rest failed, recording each one audit entry. The package schedules it every five minutes
 * with the retention jobs.
 *
 * @internal
 */
final class CompleteRevocationsCommand extends Command
{
    /** Leaves revokes still running alone: one opened this recently may not have reached its grant yet. */
    public static function minimumAgeSeconds(): int
    {
        return 300;
    }

    protected $signature = 'mcp-oauth:complete-revocations';

    protected $description = 'Complete the Connected apps revokes that failed after their grant was revoked';

    public function handle(RevokeConnectedAppAction $revokeConnectedApp, ExceptionHandler $exceptions): int
    {
        $completedCount = 0;
        $failedCount = 0;

        foreach (PendingRevocationsService::openedBefore(Date::now('UTC')->subSeconds(self::minimumAgeSeconds())) as $operation) {
            try {
                if ($revokeConnectedApp->complete($operation->id, $operation->grant_id, RevocationReasonEnum::from($operation->reason))) {
                    $completedCount++;
                }
            } catch (Throwable $exception) {
                $exceptions->report($exception);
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
