<?php

declare(strict_types=1);

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\QueryException;
use Illuminate\Database\SQLiteConnection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Laravel\Passport\AuthCode;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Laravel\Passport\RefreshToken;
use Laravel\Passport\Token;
use Qiick\McpOAuth\Actions\PurgeRevokedRecordsAction;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Events\SubjectErasedEvent;
use Qiick\McpOAuth\Export\McpOAuthExporter;
use Qiick\McpOAuth\Models\OAuthAuthCodeExchange;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\PendingAuthorizationRequestService;
use Qiick\McpOAuth\Tests\Support\TestUser;
use Qiick\Standards\Erasure\Support\ErasureFixture;

foreach (glob(__DIR__.'/Support/*.php') as $supportFile) {
    require_once $supportFile;
}

it('refuses an invalid organisation before erasure', function (): void {
    expect(fn () => app(McpOAuthEraser::class)->erase('42', (string) Str::uuid(), McpOAuthEraser::DELETE, organisationId: 'invalid'))
        ->toThrow(InvalidArgumentException::class, 'Invalid MCP OAuth erasure organisation identifier.');
});

it('refuses an empty or padded user key, instead of reporting an empty erasure', function (string $userId): void {
    $publicId = (string) Str::uuid();

    expect(fn () => app(McpOAuthEraser::class)->erase($userId, $publicId, McpOAuthEraser::DELETE))
        ->toThrow(InvalidArgumentException::class, 'Invalid MCP OAuth erasure user identifier.')
        ->and(fn () => app(McpOAuthExporter::class)->export($userId, $publicId))
        ->toThrow(InvalidArgumentException::class, 'Invalid MCP OAuth export user identifier.');
})->with(['', ' ', '1 ', "1\n", ' 1']);

it('counts and removes account consent versions only during full erasure', function (): void {
    $userId = (string) TestUser::query()->create()->getKey();
    $publicId = (string) Str::uuid7();
    $key = PendingAuthorizationRequestService::lifecycleKey($userId);
    app(PendingAuthorizationRequestService::class)->invalidateAfterAccountChange($userId);
    $eraser = app(McpOAuthEraser::class);

    $scoped = $eraser->erase($userId, $publicId, McpOAuthEraser::DELETE, organisationId: (string) Str::uuid7());
    expect($scoped->stores['cache:pending-authorization'])->toBe(['deleted' => 0, 'anonymised' => 0, 'kept' => 1, 'reason' => 'outside_organisation_scope'])->and(cache()->has($key))->toBeTrue();

    $full = $eraser->erase($userId, $publicId, McpOAuthEraser::DELETE);
    expect($full->stores['cache:pending-authorization']['deleted'])->toBe(1)->and(cache()->has($key))->toBeFalse();
});

it('locks the subject bindings before erasing refresh tokens and preserves them until credential attribution is finished', function (bool $isScoped): void {
    /** @var ErasureFixture $fixture */
    $fixture = require __DIR__.'/fixture.php';
    $subject = $fixture->makePerson();
    $organisationId = $isScoped ? (string) Str::uuid() : null;
    $fixture->seed($subject, $organisationId);
    $queries = [];
    DB::listen(static function (QueryExecuted $query) use (&$queries): void {
        if (preg_match('/^(?:select \S+ from .?oauth_grant_bindings|delete from .?oauth_(?:refresh_tokens|grant_bindings))\b/', $query->sql) === 1) {
            $queries[] = $query->sql;
        }
    });

    app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE, $organisationId));

    $order = array_map(static fn (string $sql): string => match (true) {
        str_starts_with($sql, 'delete') => str_contains($sql, 'oauth_refresh_tokens') ? 'delete refresh token' : 'delete binding',
        preg_match('/where .?user_identifier.? = /', $sql) === 1 => 'read bindings',
        default => 'lock binding',
    }, $queries);

    // Then the pass after the commit, which finds nothing left.
    expect($order)->toBe(['read bindings', 'lock binding', 'delete refresh token', 'read bindings', 'delete binding', 'read bindings', 'read bindings']);

    if ($isScoped) {
        expect($queries[0])->toContain('organisation_id');
    }

    if (DB::connection()->getDriverName() !== 'sqlite') {
        expect($queries[1])->toEndWith('for update');
    }
})->with(['full erasure' => false, 'tenant erasure' => true]);

it('locks nothing in a dry run', function (): void {
    /** @var ErasureFixture $fixture */
    $fixture = require __DIR__.'/fixture.php';
    $subject = $fixture->makePerson();
    $fixture->seed($subject, null);
    $rowReads = [];
    DB::listen(static function (QueryExecuted $query) use (&$rowReads): void {
        // SQLite has no FOR UPDATE: a lock is the only read of a row by its key.
        if (preg_match('/^select \* from \S+ where .?(?:grant_)?id.? = /', $query->sql) === 1) {
            $rowReads[] = $query->sql;
        }
    });

    app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE, isDryRun: true));
    expect($rowReads)->toBe([]);

    app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE));
    expect($rowReads)->toHaveCount(2);
});

it('reports a failed pass after the commit without the values of the person, and no completed erasure', function (): void {
    Event::fake([SubjectErasedEvent::class]);
    $userId = (string) TestUser::query()->create()->getKey();
    $isArmed = true;
    DB::connection()->beforeExecuting(static function (string $sql) use ($userId, &$isArmed): void {
        if ($isArmed && DB::transactionLevel() === 1 && str_contains($sql, 'oauth_grant_bindings')) {
            throw new QueryException('testing', $sql, [$userId], new PDOException('Lock wait timeout exceeded'));
        }
    });

    // The erasure runs in the savepoint of the caller, the pass after its commit does not.
    expect(fn () => DB::transaction(fn () => app(McpOAuthEraser::class)->erase($userId, (string) Str::uuid(), McpOAuthEraser::DELETE)))
        ->toThrow(RuntimeException::class, 'MCP OAuth erasure could not access its data stores.');
    // PostgreSQL rolls the migrations back in a transaction too.
    $isArmed = false;
    Event::assertNotDispatched(SubjectErasedEvent::class);
});

it('hides the values of the person when a deadlock leaves the caller transaction as a bare PDOException', function (): void {
    Event::fake([SubjectErasedEvent::class]);
    $userId = (string) TestUser::query()->create()->getKey();
    $isArmed = true;
    // Inside a caller's transaction Laravel rethrows a deadlock as DeadlockException, a PDOException with the bindings.
    DB::connection()->beforeExecuting(static function (string $sql) use ($userId, &$isArmed): void {
        if ($isArmed && DB::transactionLevel() === 2 && str_contains($sql, 'oauth_grant_bindings')) {
            throw new PDOException("Deadlock found: {$sql} (user_identifier = {$userId})");
        }
    });

    try {
        expect(fn () => DB::transaction(fn () => app(McpOAuthEraser::class)->erase($userId, (string) Str::uuid(), McpOAuthEraser::DELETE)))
            ->toThrow(RuntimeException::class, 'MCP OAuth erasure could not access its data stores.');
    } finally {
        $isArmed = false;
    }

    Event::assertNotDispatched(SubjectErasedEvent::class);
});

it('retains the decision through its existing or newly started retention window', function (): void {
    $this->freezeSecond();
    $user = TestUser::query()->create();
    $userId = (string) $user->getKey();
    $userPublicId = (string) Str::uuid();
    $clientId = (string) Str::uuid();
    $approval = OAuthConsentRecord::query()->create([
        'client_id' => $clientId,
        'user_identifier' => $userId,
        'grant_id' => (string) Str::uuid(),
        'decision' => 'approved',
        'redirect_uri' => 'https://client.example.test/callback',
        'redirect_host' => 'client.example.test',
        'requested_scopes' => ['mcp:use'],
        'all_resources' => true,
    ]);
    $denial = OAuthConsentRecord::query()->create([
        'client_id' => $clientId,
        'user_identifier' => $userId,
        'decision' => 'denied',
        'redirect_uri' => 'https://client.example.test/callback',
        'redirect_host' => 'client.example.test',
        'requested_scopes' => ['mcp:use'],
        'retention_until' => now()->addDays(10),
    ]);

    $report = app(McpOAuthEraser::class)->erase($userId, $userPublicId, McpOAuthEraser::DELETE);

    expect($report->changed())->toBe(2)
        ->and($report->toArray())->toBe([
            'package' => 'qiick/laravel-mcp-oauth',
            'mode' => McpOAuthEraser::DELETE,
            'dry_run' => false,
            'stores' => $report->stores,
        ])
        ->and($report->stores['oauth_consent_records'])->toBe([
            'deleted' => 0, 'anonymised' => 2, 'kept' => 2, 'reason' => 'consent_evidence',
        ])
        ->and(TestUser::query()->whereKey($userId)->exists())->toBeTrue();
    $approval->refresh();
    $denial->refresh();
    expect($approval->decision)->toBe('approved')
        ->and($approval->user_identifier)->toBeNull()
        ->and($approval->all_resources)->toBeFalse()
        ->and($approval->retention_until->equalTo(now()->addDays(90)))->toBeTrue()
        ->and($denial->decision)->toBe('denied')
        ->and($denial->retention_until->equalTo(now()->addDays(10)))->toBeTrue();

    $this->travel(10)->days();
    $purge = app(PurgeRevokedRecordsAction::class);
    $purge->execute(isDryRun: false);
    expect(OAuthConsentRecord::query()->count())->toBe(2);

    $this->travel(1)->seconds();
    $purge->execute(isDryRun: false);
    expect(OAuthConsentRecord::query()->pluck('decision')->all())->toBe(['approved']);
});

it('refuses erasure when a Passport credential store uses another connection', function (string $store): void {
    config(['database.connections.erasure_split' => ['driver' => 'sqlite', 'database' => ':memory:']]);
    $authCodeModel = Passport::authCodeModel();
    $tokenModel = Passport::tokenModel();
    $refreshTokenModel = Passport::refreshTokenModel();
    $clientModel = Passport::clientModel();

    try {
        match ($store) {
            'clients' => Passport::useClientModel((new class extends Client
            {
                protected $connection = 'erasure_split';
            })::class),
            'authorization codes' => Passport::useAuthCodeModel((new class extends AuthCode
            {
                protected $connection = 'erasure_split';
            })::class),
            'access tokens' => Passport::useTokenModel((new class extends Token
            {
                protected $connection = 'erasure_split';
            })::class),
            'refresh tokens' => Passport::useRefreshTokenModel((new class extends RefreshToken
            {
                protected $connection = 'erasure_split';
            })::class),
        };

        expect(fn () => app(McpOAuthEraser::class)->erase('42', (string) Str::uuid(), McpOAuthEraser::DELETE, dryRun: true))
            ->toThrow(LogicException::class, 'MCP OAuth erasure requires its stores to share a database connection.');
    } finally {
        Passport::useAuthCodeModel($authCodeModel);
        Passport::useTokenModel($tokenModel);
        Passport::useRefreshTokenModel($refreshTokenModel);
        Passport::useClientModel($clientModel);
        DB::purge('erasure_split');
    }
})->with(['authorization codes', 'access tokens', 'refresh tokens', 'clients']);

it('keeps textual identity matching and only adds the bigint lookup for canonical keys', function (string $driver, string $userId, string $comparison, array $bindings): void {
    $defaultConnection = DB::getDefaultConnection();
    $passportConnection = config('passport.connection');
    config([
        'database.connections.erasure_probe' => ['driver' => 'erasure_probe'],
        'passport.connection' => 'erasure_probe',
    ]);
    // Use a local PDO for the transaction and capture the queries without executing them.
    DB::extend('erasure_probe', fn () => $driver === 'mysql-on-mariadb'
        // A MariaDB server reached through Laravel's mysql driver.
        ? new class(new PDO('sqlite::memory:'), ':memory:', config: ['driver' => 'mysql']) extends MySqlConnection
        {
            public function isMaria(): bool
            {
                return true;
            }
        }
        : new SQLiteConnection(new PDO('sqlite::memory:'), ':memory:', config: ['driver' => $driver]));
    DB::setDefaultConnection('erasure_probe');

    try {
        $hostQuery = null;
        $connection = DB::connection();
        $connection->listen(function (QueryExecuted $query) use ($connection, &$hostQuery): void {
            if ($query->connection === $connection && str_contains($query->sql, 'oauth_blocked_redirect_hosts')) {
                $hostQuery = $query;
            }
        });
        $connection->pretend(fn () => app(McpOAuthEraser::class)->erase(
            $userId, (string) Str::uuid(), McpOAuthEraser::DELETE, dryRun: true,
        ));

        expect($hostQuery)->toBeInstanceOf(QueryExecuted::class)
            ->and($hostQuery->sql)->toContain(str_replace('created_by', $connection->getQueryGrammar()->wrap('created_by'), $comparison))
            ->and($hostQuery->bindings)->toBe($bindings);
    } finally {
        DB::setDefaultConnection($defaultConnection);
        config(['passport.connection' => $passportConnection]);
        DB::purge('erasure_probe');
    }
})->with([
    'SQLite canonical key' => ['sqlite', '42', 'cast(created_by as text) collate binary = ?', ['42', '42']],
    'PostgreSQL text key' => ['pgsql', 'abc', 'cast(created_by as text) collate "C" = ?', ['abc']],
    'MySQL leading zeros' => ['mysql', '0042', 'cast(created_by as char character set utf8mb4) collate utf8mb4_0900_bin = ?', ['0042']],
    'MariaDB through the mysql driver' => ['mysql-on-mariadb', 'abc', 'cast(created_by as char character set utf8mb4) collate utf8mb4_nopad_bin = ?', ['abc']],
    'MariaDB UUID' => ['mariadb', 'd6908b27-1ee5-456e-aa31-7944435476a7', 'cast(created_by as char character set utf8mb4) collate utf8mb4_nopad_bin = ?', ['d6908b27-1ee5-456e-aa31-7944435476a7']],
]);

it('erases orphaned and legacy code exchanges and the person\'s codes of every existing client', function (): void {
    $user = TestUser::query()->create();
    $userId = (string) $user->getKey();
    $mcpClientId = (string) Str::uuid();
    $externalClientId = (string) Str::uuid();
    $grantId = (string) Str::uuid();
    $mcpCodeId = Str::random(80);
    $externalCodeId = Str::random(80);
    $bystanderCodeId = Str::random(80);
    OAuthClientMetadata::query()->create(['client_id' => $mcpClientId, 'registration_source' => 'admin']);
    DB::table('oauth_clients')->insert([
        ['id' => $mcpClientId, 'name' => 'MCP client', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false],
        ['id' => $externalClientId, 'name' => 'Product client', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false],
    ]);

    DB::table('oauth_auth_codes')->insert([
        ['id' => $mcpCodeId, 'user_id' => $userId, 'client_id' => $mcpClientId, 'revoked' => true],
        ['id' => $externalCodeId, 'user_id' => $userId, 'client_id' => $externalClientId, 'revoked' => false],
        ['id' => $bystanderCodeId, 'user_id' => $userId + 1, 'client_id' => $externalClientId, 'revoked' => false],
    ]);
    OAuthAuthCodeExchange::query()->create(['auth_code_id' => $mcpCodeId, 'grant_id' => (string) Str::uuid()]);
    OAuthAuthCodeExchange::query()->create(['auth_code_id' => 'legacy-orphan', 'grant_id' => $grantId]);
    OAuthAuthCodeExchange::query()->create([
        'auth_code_id' => 'attributed-orphan', 'grant_id' => (string) Str::uuid(), 'user_identifier' => $userId,
    ]);

    $report = app(McpOAuthEraser::class)->erase($userId, (string) Str::uuid(), McpOAuthEraser::ANONYMISE, [$grantId]);

    // A client without metadata may be the product's own or one whose row was
    // lost: the person's code goes either way, in the same statement.
    expect($report->stores['oauth_auth_code_exchanges']['deleted'])->toBe(3)
        ->and($report->stores['oauth_auth_codes']['deleted'])->toBe(2)
        ->and(OAuthAuthCodeExchange::query()->count())->toBe(0)
        ->and(DB::table('oauth_auth_codes')->pluck('id')->all())->toBe([$bystanderCodeId]);
});
