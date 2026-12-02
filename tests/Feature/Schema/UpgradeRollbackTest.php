<?php

declare(strict_types=1);

use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;

/*
 * UPGRADING.md, "Before the release candidate": the published package
 * migrations often share a batch with the product's, so the documented
 * rollback names only the package files with --path. Run on its own connection, with
 * a product migration in the same batch.
 */
it('rolls back only the package migrations when the rollback names them with --path', function (): void {
    $directory = sys_get_temp_dir().'/mcp-oauth-upgrade-'.bin2hex(random_bytes(6));
    File::makeDirectory($directory);
    File::put($directory.'/0001_01_01_000000_create_users_table.php', <<<'PHP'
        <?php

        use Illuminate\Database\Migrations\Migration;
        use Illuminate\Database\Schema\Blueprint;
        use Illuminate\Support\Facades\Schema;

        return new class extends Migration
        {
            public function up(): void
            {
                Schema::create('users', function (Blueprint $table): void {
                    $table->id();
                });
                Schema::create('principals', function (Blueprint $table): void {
                    $table->uuid('id')->primary();
                });
            }

            public function down(): void
            {
                Schema::dropIfExists('principals');
                Schema::dropIfExists('users');
            }
        };
        PHP);
    $packageMigrations = [];

    foreach (File::files(dirname(__DIR__, 3).'/database/migrations') as $migration) {
        File::copy($migration->getPathname(), $directory.'/'.$migration->getFilename());
        $packageMigrations[] = $directory.'/'.$migration->getFilename();
    }

    $passportConnection = config('passport.connection');
    config([
        'database.connections.upgrade_probe' => ['driver' => 'sqlite', 'database' => ':memory:', 'foreign_key_constraints' => true],
        'passport.connection' => 'upgrade_probe',
    ]);
    $defaultConnection = DB::getDefaultConnection();
    DB::setDefaultConnection('upgrade_probe');

    try {
        Artisan::call('migrate', ['--database' => 'upgrade_probe', '--path' => $directory, '--realpath' => true]);
        DB::table('users')->insert(['id' => 1]);

        Artisan::call('migrate:rollback', ['--database' => 'upgrade_probe', '--path' => $packageMigrations, '--realpath' => true]);

        expect(DB::table('users')->pluck('id')->all())->toBe([1])
            ->and(Schema::hasTable('oauth_client_metadata'))->toBeFalse()
            ->and(Schema::hasTable('oauth_blocked_redirect_hosts'))->toBeFalse()
            ->and(Schema::hasTable('oauth_consent_records'))->toBeFalse()
            ->and(Schema::hasTable('oauth_grant_bindings'))->toBeFalse()
            ->and(Schema::hasTable('principals'))->toBeTrue()
            ->and(Schema::hasTable('oauth_auth_code_exchanges'))->toBeFalse();
    } finally {
        DB::setDefaultConnection($defaultConnection);
        config(['passport.connection' => $passportConnection]);
        DB::purge('upgrade_probe');
        File::deleteDirectory($directory);
    }
});

it('keeps the binding migration usable when the optional trigger creation is denied', function (int $driverCode, string $sqlState, bool $isPermissionError): void {
    $migration = require __DIR__.'/../../../database/migrations/2026_12_02_100000_create_oauth_grant_bindings_table.php';
    $migration->down();
    Log::spy();

    DB::connection()->beforeExecuting(static function (string $sql) use ($driverCode, $sqlState): void {
        if (str_starts_with($sql, 'CREATE TRIGGER')) {
            $driverException = new PDOException('example driver information');
            $driverException->errorInfo = [$sqlState, $driverCode, $driverException->getMessage()];
            (new ReflectionProperty(Exception::class, 'code'))->setValue($driverException, $sqlState);

            throw new QueryException('test', $sql, [], $driverException);
        }
    });

    if (! $isPermissionError) {
        expect(fn () => $migration->up())->toThrow(QueryException::class, 'example driver information');
        Log::shouldNotHaveReceived('warning');

        return;
    }

    $migration->up();

    expect(Schema::hasTable('oauth_grant_bindings'))->toBeTrue();
    Log::shouldHaveReceived('warning')->once()->withArgs(static fn (string $warning): bool => str_contains($warning, 'skipped the optional client organisation trigger')
        && str_contains($warning, 'lacks permission') && str_contains($warning, 'ReassignClientOrganisationAction')
        && ! str_contains($warning, 'example driver information'));

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('Client organisation trigger: not installed or not visible')
        ->assertSuccessful();

    $migration->down();
    expect(Schema::hasTable('oauth_grant_bindings'))->toBeFalse()
        ->and(Schema::hasTable('oauth_client_metadata'))->toBeTrue();
})->with([
    'MySQL binary logging' => [1419, 'HY000', true],
    'MySQL trigger table privilege' => [1142, '42000', true],
    'MySQL administrative privilege' => [1227, '42000', true],
    'PostgreSQL trigger privilege' => [7, '42501', true],
    'unrelated DDL failure' => [1064, '42000', false],
]);
