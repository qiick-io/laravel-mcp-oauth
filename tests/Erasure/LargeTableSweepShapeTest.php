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
    DB::table('oauth_refresh_tokens')->insert(['id' => 'detached-refresh', 'access_token_id' => 'purged-token', 'revoked' => false, 'expires_at' => now()->addDay()]);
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

    expect($quadratic)->toBe([]);

    if ($run === 'prune-unused-clients') {
        // The plain comparison beside the exact one lets PostgreSQL use the primary key index.
        expect(implode("\n", $statements))->toMatch('/.oauth_access_tokens.\..id. = .oauth_refresh_tokens.\..access_token_id. and/');
    }
})->with(['erasure', 'prune-unused-clients']);

/*
 * MariaDB materialises every access token id for each anti-join over the whole
 * refresh token table: 14 to 27 s a page at 1,100,000 access tokens. Bounded
 * to one page of primary keys it probes that page only.
 */
it('only looks for detached refresh tokens within a page of primary keys', function (bool $isDryRun): void {
    DB::table('oauth_refresh_tokens')->insert(['id' => 'detached-refresh', 'access_token_id' => 'purged-token', 'revoked' => false, 'expires_at' => now()->addDay()]);
    $sweeps = [];
    DB::listen(static function (QueryExecuted $query) use (&$sweeps): void {
        $sql = str_replace(['`', '"'], '', strtolower($query->sql));

        if (preg_match('/^(select|delete).* from oauth_refresh_tokens where not exists/', $sql) === 1) {
            $sweeps[] = $sql;
        }
    });

    $this->artisan('mcp-oauth:prune-unused-clients', $isDryRun ? ['--dry-run' => true] : [])
        ->expectsOutput(($isDryRun ? 'Would delete' : 'Deleted').' 1 refresh tokens whose access token is gone.')
        ->assertSuccessful();

    expect($sweeps)->toHaveCount($isDryRun ? 1 : 2)
        ->each->toContain(' and id in (?')
        ->and(DB::table('oauth_refresh_tokens')->count())->toBe($isDryRun ? 1 : 0);
})->with(['dry run' => true, 'real run' => false]);

/*
 * On MySQL the erasure of one person swept every detached refresh token inside
 * its transaction. The next-key locks held other users' refreshes until the
 * commit, 50 s and then a lock wait timeout.
 */
it('neither reports nor locks the rows of others while it erases a person', function (): void {
    foreach (range(1, 50) as $number) {
        DB::table('oauth_refresh_tokens')->insert(['id' => "detached-{$number}", 'access_token_id' => "purged-{$number}", 'revoked' => false, 'expires_at' => now()->subHour()]);
    }

    $clientId = (string) $this->createClient()->getKey();
    $token = static fn (string $id, int|string $userId): array => ['id' => $id, 'user_id' => $userId, 'client_id' => $clientId, 'scopes' => '[]', 'revoked' => false, 'expires_at' => now()->addHour()];
    $userId = (string) TestUser::query()->create()->getKey();
    $otherUserId = (string) TestUser::query()->create()->getKey();
    DB::table('oauth_access_tokens')->insert([$token('purged-2a', $userId), $token('other-token', $otherUserId)]);
    DB::table('oauth_refresh_tokens')->insert([
        ['id' => 'own-refresh', 'access_token_id' => 'purged-2a', 'revoked' => false, 'expires_at' => now()->addDay()],
        ['id' => 'other-refresh', 'access_token_id' => 'other-token', 'revoked' => false, 'expires_at' => now()->addDay()],
    ]);
    $driver = DB::connection()->getDriverName();

    if ($driver !== 'sqlite') {
        config()->set('database.connections.refreshing_user', DB::connection()->getConfig());
        DB::connection('refreshing_user')->statement($driver === 'pgsql' ? "set lock_timeout = '1s'" : 'set innodb_lock_wait_timeout = 1');
    }

    try {
        $report = DB::transaction(function () use ($userId, $otherUserId, $token, $driver) {
            $report = app(McpOAuthEraser::class)->erase($userId, (string) Str::uuid7(), McpOAuthEraser::DELETE);

            if ($driver !== 'sqlite') {
                // The writes of another user's refresh, before the erasure commits.
                $peer = DB::connection('refreshing_user');
                $peer->table('oauth_access_tokens')->where('id', 'other-token')->update(['revoked' => true]);
                $peer->table('oauth_refresh_tokens')->where('id', 'other-refresh')->update(['revoked' => true]);
                $peer->table('oauth_access_tokens')->insert($token('purged-3a', $otherUserId));
                $peer->table('oauth_refresh_tokens')->insert(['id' => 'detached-3a', 'access_token_id' => 'purged-3a', 'revoked' => false, 'expires_at' => now()->addDay()]);
            }

            return $report;
        });
    } finally {
        DB::purge('refreshing_user');
    }

    $secondReport = app(McpOAuthEraser::class)->erase($userId, (string) Str::uuid7(), McpOAuthEraser::DELETE);

    expect($secondReport->changed())->toBe(0)
        ->and($report->stores['oauth_refresh_tokens']['deleted'])->toBe(1)
        ->and($report->changed())->toBe(2)
        ->and(DB::table('oauth_refresh_tokens')->where('id', 'like', 'detached-%')->whereNot('id', 'like', 'detached-3a%')->count())->toBe(50);
});

it('deletes detached refresh tokens in batches and keeps every attached one', function (): void {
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

    $this->artisan('mcp-oauth:prune-unused-clients')
        ->expectsOutput("Deleted {$detachedCount} refresh tokens whose access token is gone.")
        ->assertSuccessful();

    // The first page of 1,000 also holds the attached token.
    expect($deletedPerStatement)->toBe(999)
        ->and(DB::table('oauth_refresh_tokens')->pluck('access_token_id')->map(static fn (string $id): string => trim($id))->all())->toBe(['kept-token']);
});
