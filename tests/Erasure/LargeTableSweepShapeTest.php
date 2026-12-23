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
it('selects orphaned rows without NOT IN over another table', function (string $run): void {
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
        static fn (string $sql): bool => str_contains(strtolower($sql), ' not in (select '),
    ));

    expect($quadratic)->toBe([])
        // The plain comparison beside the exact one lets PostgreSQL use the primary key index.
        ->and(implode("\n", $statements))->toMatch('/.oauth_access_tokens.\..id. = .oauth_refresh_tokens.\..access_token_id. and/');
})->with(['erasure', 'prune-unused-clients']);

it('deletes detached refresh tokens in batches and keeps every attached one', function (string $run): void {
    $detachedCount = 1500;
    $rows = array_map(static fn (int $number): array => [
        'id' => "refresh-{$number}", 'access_token_id' => "gone-{$number}", 'revoked' => false, 'expires_at' => now()->addDay(),
    ], range(1, $detachedCount));

    foreach (array_chunk($rows, 250) as $chunk) {
        DB::table('oauth_refresh_tokens')->insert($chunk);
    }

    $clientId = (string) $this->createClient()->getKey();
    DB::table('oauth_access_tokens')->insert(['id' => 'kept-token', 'user_id' => 7, 'client_id' => $clientId, 'scopes' => '[]', 'revoked' => false, 'expires_at' => now()->addHour()]);
    DB::table('oauth_refresh_tokens')->insert(['id' => 'kept-refresh', 'access_token_id' => 'kept-token', 'revoked' => false, 'expires_at' => now()->addDay()]);
    $deletedPerStatement = 0;
    DB::listen(static function (QueryExecuted $query) use (&$deletedPerStatement): void {
        if (preg_match('/^delete from .oauth_refresh_tokens/', $query->sql) === 1) {
            $deletedPerStatement = max($deletedPerStatement, count($query->bindings));
        }
    });

    if ($run === 'erasure') {
        $userId = (string) TestUser::query()->create()->getKey();
        $report = app(McpOAuthEraser::class)->erase($userId, (string) Str::uuid7(), McpOAuthEraser::DELETE);
        expect($report->stores['detached:oauth_refresh_tokens']['deleted'])->toBe($detachedCount);
    } else {
        $this->artisan('mcp-oauth:prune-unused-clients')
            ->expectsOutput("Deleted {$detachedCount} refresh tokens whose access token is gone.")
            ->assertSuccessful();
    }

    expect($deletedPerStatement)->toBe(1000)
        ->and(DB::table('oauth_refresh_tokens')->pluck('access_token_id')->map(static fn (string $id): string => trim($id))->all())->toBe(['kept-token']);
})->with(['erasure', 'prune-unused-clients']);
