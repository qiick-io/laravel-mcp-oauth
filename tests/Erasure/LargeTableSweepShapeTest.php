<?php

declare(strict_types=1);

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Tests\Support\TestUser;

/**
 * PostgreSQL plans `x NOT IN (subquery)` as a hashed subplan only while the
 * subquery fits work_mem (4 MB by default, about 40,000 Passport token ids).
 * Past that it rescans the materialised subquery for every outer row: with
 * 80,000 access and refresh tokens the detached-refresh-token sweep did not
 * finish in 150 s, and with 2,000,000 an erasure of a user with no rows hit
 * a 60 s statement timeout. `NOT EXISTS` is planned as a hash anti join.
 */
it('selects detached refresh tokens without NOT IN over the access token table', function (string $run): void {
    $statements = [];
    DB::listen(static function (QueryExecuted $query) use (&$statements): void {
        $statements[] = $query->sql;
    });

    if ($run === 'erasure') {
        $userId = (string) TestUser::query()->create()->getKey();
        app(McpOAuthEraser::class)->erase($userId, (string) Str::uuid7(), McpOAuthEraser::DELETE, dryRun: true);
    } else {
        $this->artisan('mcp-oauth:prune-unused-clients', ['--dry-run' => true])->assertSuccessful();
    }

    $quadratic = array_values(array_filter(
        $statements,
        static fn (string $sql): bool => preg_match('/oauth_refresh_tokens.* not in \(select .?id.? from .?oauth_access_tokens/i', $sql) === 1,
    ));

    expect($quadratic)->toBe([]);
})->with(['erasure', 'prune-unused-clients']);
