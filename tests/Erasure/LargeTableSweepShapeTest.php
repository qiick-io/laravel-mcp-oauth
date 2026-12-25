<?php

declare(strict_types=1);

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\McpOAuth\Erasure\ErasureReport;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Tests\Support\TestUser;
use Qiick\Standards\Erasure\Support\ErasureFixture;

foreach (glob(__DIR__.'/Support/*.php') as $supportFile) {
    require_once $supportFile;
}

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
 * InnoDB locks every row and gap that a write scans until the commit, and
 * MariaDB 10.11 scans a small table even for a list of primary keys. An erasure
 * that swept all detached tokens held other users' refreshes for 50 s.
 */
it('neither reports nor locks the rows of others while it erases a person', function (): void {
    /** @var ErasureFixture $fixture */
    $fixture = require __DIR__.'/fixture.php';
    [$subject, $other] = [$fixture->makePerson(), $fixture->makePerson()];

    // Two rows of the person in every store: a list of keys, not one.
    foreach ([$subject, $subject, $other] as $index => $person) {
        $fixture->seed($person, $index === 1 ? (string) Str::uuid() : null);
    }

    foreach (range(1, 50) as $number) {
        DB::table('oauth_refresh_tokens')->insert(['id' => "detached-{$number}", 'access_token_id' => "purged-{$number}", 'revoked' => false, 'expires_at' => now()->subHour()]);
    }

    $clientId = (string) DB::table('oauth_access_tokens')->where('user_id', $other->userId)->value('client_id');
    $driver = DB::connection()->getDriverName();

    if ($driver !== 'sqlite') {
        config()->set('database.connections.other_user', DB::connection()->getConfig());
        DB::connection('other_user')->statement($driver === 'pgsql' ? "set lock_timeout = '1s'" : 'set innodb_lock_wait_timeout = 1');
    }

    try {
        $report = DB::transaction(function () use ($subject, $other, $clientId, $driver): ErasureReport {
            $report = app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE));

            if ($driver === 'sqlite') {
                return $report;
            }

            // Before the erasure commits, the other user writes their rows and issues tokens
            // that sort before, between and after everyone else's.
            $peer = DB::connection('other_user');
            $peer->table('oauth_access_tokens')->where('user_id', $other->userId)->pluck('id')
                ->each(fn (string $id) => $peer->table('oauth_access_tokens')->where('id', $id)->update(['revoked' => true]))
                ->each(fn (string $id) => $peer->table('oauth_refresh_tokens')
                    ->where('id', $peer->table('oauth_refresh_tokens')->where('access_token_id', $id)->value('id'))->update(['revoked' => true]));

            foreach (['oauth_grant_bindings' => 'grant_id', 'oauth_auth_code_exchanges' => 'auth_code_id', 'oauth_consent_records' => 'id', 'oauth_pending_revocations' => 'id'] as $table => $key) {
                $id = $peer->table($table)->where('user_identifier', $other->userId)->value($key);
                expect($peer->table($table)->where($key, $id)->lockForUpdate()->get())->toHaveCount(1, $table);
            }

            foreach (['oauth_auth_codes' => 'user_id', 'oauth_blocked_redirect_hosts' => 'created_by'] as $table => $owner) {
                $id = $peer->table($table)->where($owner, $other->userId)->value('id');
                expect($peer->table($table)->where('id', $id)->lockForUpdate()->get())->toHaveCount(1, $table);
            }

            foreach (['!', '0', '5', '9', 'a', 'f', 'purged-25a', 'z'] as $id) {
                $peer->table('oauth_access_tokens')->insert(['id' => $id, 'user_id' => $other->userId, 'client_id' => $clientId, 'scopes' => '[]', 'revoked' => false, 'expires_at' => now()->addHour()]);
                $peer->table('oauth_refresh_tokens')->insert(['id' => $id, 'access_token_id' => $id, 'revoked' => false, 'expires_at' => now()->addDay()]);
            }

            return $report;
        });
    } finally {
        DB::purge('other_user');
    }

    expect($report->stores['oauth_refresh_tokens']['deleted'])->toBe(2)
        ->and($report->stores['oauth_access_tokens']['deleted'])->toBe(2)
        ->and(app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE))->changed())->toBe(0)
        ->and(DB::table('oauth_refresh_tokens')->where('id', 'like', 'detached-%')->count())->toBe(50);
});

it('erases a token that a refresh committed after the erasure had read the tokens', function (): void {
    /** @var ErasureFixture $fixture */
    $fixture = require __DIR__.'/fixture.php';
    $subject = $fixture->makePerson();
    $fixture->seed($subject, null);
    $clientId = (string) DB::table('oauth_access_tokens')->where('user_id', $subject->userId)->value('client_id');
    $isIssued = false;
    DB::listen(static function (QueryExecuted $query) use ($subject, $clientId, &$isIssued): void {
        if (! $isIssued && preg_match('/^delete from .oauth_access_tokens./', $query->sql) === 1) {
            $isIssued = true;
            DB::table('oauth_access_tokens')->insert(['id' => 'late-token', 'user_id' => $subject->userId, 'client_id' => $clientId, 'scopes' => '[]', 'revoked' => false, 'expires_at' => now()->addHour()]);
            DB::table('oauth_refresh_tokens')->insert(['id' => 'late-refresh', 'access_token_id' => 'late-token', 'revoked' => false, 'expires_at' => now()->addDay()]);
        }
    });

    app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE));

    expect($isIssued)->toBeTrue()
        ->and(DB::table('oauth_access_tokens')->where('user_id', $subject->userId)->count())->toBe(0)
        ->and(DB::table('oauth_refresh_tokens')->count())->toBe(0);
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
