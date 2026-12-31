<?php

declare(strict_types=1);

use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

/*
 * Published package migrations may share a batch with product migrations.
 * Exercise the rollback by path on its own connection with a product
 * migration in the same batch.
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
            ->and(Schema::hasTable('oauth_signing_keys'))->toBeFalse()
            ->and(Schema::hasTable('oauth_pending_revocations'))->toBeFalse()
            ->and(Schema::hasTable('principals'))->toBeTrue()
            ->and(Schema::hasTable('oauth_auth_code_exchanges'))->toBeFalse();
    } finally {
        DB::setDefaultConnection($defaultConnection);
        config(['passport.connection' => $passportConnection]);
        DB::purge('upgrade_probe');
        File::deleteDirectory($directory);
    }
});

it('adds and rolls back revocation and signing bookkeeping without replacing existing rows', function (): void {
    $signing = require __DIR__.'/../../../database/migrations/2026_12_14_100000_add_bookkeeping_to_oauth_signing_keys_table.php';
    $pending = require __DIR__.'/../../../database/migrations/2026_12_14_100100_add_schema_version_to_oauth_pending_revocations_table.php';
    $signing->down();
    $pending->down();

    $key = ['id' => 'issuer', 'revision' => (string) Str::uuid(), 'ciphertext' => 'existing-ring'];
    $clientId = (string) Str::uuid();
    DB::table('oauth_signing_keys')->insert($key);
    DB::table('oauth_pending_revocations')->insert(['id' => $clientId, 'client_id' => $clientId, 'created_at' => now('UTC')]);

    $signing->up();
    $pending->up();

    expect((array) DB::table('oauth_signing_keys')->sole())->toMatchArray([...$key, 'schema_version' => 1, 'created_at' => null, 'updated_at' => null])
        ->and(DB::table('oauth_pending_revocations')->value('schema_version'))->toBe(1);

    $signing->down();
    $pending->down();

    expect((array) DB::table('oauth_signing_keys')->sole())->toBe($key)
        ->and(DB::table('oauth_pending_revocations')->value('client_id'))->toBe($clientId);

    $signing->up();
    $pending->up();
});

/** @return list<string> the index names of a table that start with client_id */
function clientIdIndexes(string $table): array
{
    return array_values(array_column(array_filter(Schema::getIndexes($table), static fn (array $index): bool => $index['columns'][0] === 'client_id'), 'name'));
}

it('indexes client_id on the Passport tables of a release candidate install, keeping its rows', function (): void {
    $indexes = require __DIR__.'/../../../database/migrations/2026_12_23_100000_add_client_id_indexes_to_passport_token_tables.php';

    // A new install publishes Passport's migrations with a later date.
    $indexes->up();
    $indexes->down();
    expect(Schema::hasTable('oauth_access_tokens'))->toBeFalse();

    foreach (glob(__DIR__.'/../../../vendor/laravel/passport/database/migrations/2016_*.php') ?: [] as $passportMigration) {
        (require $passportMigration)->up();
    }

    $clientId = (string) Str::uuid();
    DB::table('oauth_access_tokens')->insert(['id' => 'token', 'client_id' => $clientId, 'revoked' => false]);
    DB::table('oauth_auth_codes')->insert(['id' => 'code', 'user_id' => 7, 'client_id' => $clientId, 'revoked' => false]);
    $missing = static fn (string $table): string => "Missing index on [{$table}.client_id]. Add \$table->index('client_id') in a migration that runs after Passport's.";
    $this->artisan('mcp-oauth:check')
        ->expectsOutput($missing('oauth_access_tokens'))
        ->expectsOutput($missing('oauth_auth_codes'))
        ->assertFailed();

    $indexes->up();
    $indexes->up();

    expect(clientIdIndexes('oauth_access_tokens'))->toBe(['mcp_oauth_access_tokens_client_index'])
        ->and(clientIdIndexes('oauth_auth_codes'))->toBe(['mcp_oauth_auth_codes_client_index'])
        ->and(DB::table('oauth_access_tokens')->value('client_id'))->toBe($clientId)
        ->and(DB::table('oauth_auth_codes')->value('client_id'))->toBe($clientId);
    $this->artisan('mcp-oauth:check')->doesntExpectOutputToContain('client_id].');

    $indexes->down();

    expect(clientIdIndexes('oauth_access_tokens'))->toBe([])
        ->and(clientIdIndexes('oauth_auth_codes'))->toBe([]);
});

it('leaves an index the host already has on client_id alone', function (): void {
    $indexes = require __DIR__.'/../../../database/migrations/2026_12_23_100000_add_client_id_indexes_to_passport_token_tables.php';
    Schema::create('oauth_access_tokens', static function (Blueprint $table): void {
        $table->uuid('client_id');
        $table->boolean('revoked');
        $table->index(['client_id', 'revoked'], 'host_client_index');
    });

    $indexes->up();
    $indexes->down();

    expect(clientIdIndexes('oauth_access_tokens'))->toBe(['host_client_index']);
});

it('keeps the binding migration usable when the optional trigger creation is denied', function (int $driverCode, string $sqlState, bool $isPermissionError): void {
    $bindings = require __DIR__.'/../../../database/migrations/2026_12_02_100000_create_oauth_grant_bindings_table.php';
    $bindings->down();
    Log::spy();

    DB::connection()->beforeExecuting(static function (string $sql) use ($driverCode, $sqlState): void {
        if (str_starts_with($sql, 'CREATE TRIGGER') || str_starts_with($sql, 'CREATE OR REPLACE TRIGGER')) {
            $driverException = new PDOException('example driver information');
            $driverException->errorInfo = [$sqlState, $driverCode, $driverException->getMessage()];
            (new ReflectionProperty(Exception::class, 'code'))->setValue($driverException, $sqlState);

            throw new QueryException('test', $sql, [], $driverException);
        }
    });

    if (! $isPermissionError) {
        expect(fn () => $bindings->up())->toThrow(QueryException::class, 'example driver information');
        Log::shouldNotHaveReceived('warning');

        return;
    }

    $bindings->up();

    expect(Schema::hasTable('oauth_grant_bindings'))->toBeTrue();
    Log::shouldHaveReceived('warning')->once()->withArgs(static fn (string $warning): bool => str_contains($warning, 'skipped the optional client organisation trigger')
        && str_contains($warning, 'lacks permission') && str_contains($warning, 'ReassignClientOrganisationAction')
        && ! str_contains($warning, 'example driver information'));

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('Client organisation trigger: not installed or not visible')
        ->expectsOutput('Expected client organisation trigger is not installed or not visible.')
        ->assertFailed();

    config()->set('mcp-oauth.migrations.client_organisation_trigger', false);
    Schema::create('oauth_access_tokens', static function (Blueprint $table): void {
        $table->uuid('grant_binding_id');
        $table->string('audience', 512)->nullable();
        $table->uuid('client_id')->index();
    });
    Schema::create('oauth_auth_codes', static fn (Blueprint $table) => $table->uuid('client_id')->index());
    $this->artisan('mcp-oauth:check')
        ->expectsOutput('Client organisation trigger: not installed or not visible')
        ->assertSuccessful();

    $bindings->down();
    expect(Schema::hasTable('oauth_grant_bindings'))->toBeFalse()
        ->and(Schema::hasTable('oauth_client_metadata'))->toBeTrue();
})->with([
    'MySQL binary logging' => [1419, 'HY000', true],
    'MySQL trigger table privilege' => [1142, '42000', true],
    'MySQL administrative privilege' => [1227, '42000', true],
    'PostgreSQL trigger privilege' => [7, '42501', true],
    'unrelated DDL failure' => [1064, '42000', false],
]);

it('rejects installed OAuth schema drift even when OAuth is switched off', function (Closure $change, string $problem): void {
    $change();

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('OAuth: off')
        ->expectsOutput('OAuth schema check failed. Run the package migrations and check the database privileges.')
        ->expectsOutput($problem)
        ->assertFailed();
})->with([
    'incorrect column type' => [
        static fn () => Schema::table('oauth_client_metadata', static fn (Blueprint $table) => $table->text('application_type')->nullable()->change()),
        'Column [oauth_client_metadata.application_type] must have type [varchar(16)], found [text].',
    ],
    'narrow column' => [
        static function (): void {
            if (DB::connection()->getDriverName() === 'sqlite') {
                Schema::table('oauth_client_metadata', static fn (Blueprint $table) => $table->dropColumn('token_endpoint_auth_method'));
                DB::statement('ALTER TABLE oauth_client_metadata ADD token_endpoint_auth_method character varying(64)');

                return;
            }

            Schema::table('oauth_client_metadata', static fn (Blueprint $table) => $table->string('token_endpoint_auth_method', 64)->nullable()->change());
        },
        'Column [oauth_client_metadata.token_endpoint_auth_method] must have type [varchar(128)], found [varchar(64)].',
    ],
    'missing column' => [
        static fn () => Schema::table('oauth_consent_records', static fn (Blueprint $table) => $table->dropColumn('locale')),
        'Column [oauth_consent_records.locale] is missing.',
    ],
    'unexpectedly nullable column' => [
        static fn () => Schema::table('oauth_auth_code_exchanges', static fn (Blueprint $table) => $table->unsignedSmallInteger('schema_version')->nullable()->change()),
        'Column [oauth_auth_code_exchanges.schema_version] must be NOT NULL.',
    ],
    'missing binding version' => [
        static fn () => Schema::table('oauth_grant_bindings', static fn (Blueprint $table) => $table->dropColumn('schema_version')),
        'Column [oauth_grant_bindings.schema_version] is missing.',
    ],
    'missing composite index' => [
        static fn () => Schema::table('oauth_grant_bindings', static fn (Blueprint $table) => $table->dropIndex('oauth_binding_organisation_user_index')),
        'Missing index on [oauth_grant_bindings.organisation_id, user_identifier].',
    ],
    'ordinary index instead of unique' => [
        static fn () => Schema::table('oauth_grant_bindings', static function (Blueprint $table): void {
            $table->dropUnique(['passport_binding_key']);
            $table->index(['passport_binding_key']);
        }),
        'Missing unique index on [oauth_grant_bindings.passport_binding_key].',
    ],
    'missing primary index' => [
        static function (): void {
            Schema::drop('oauth_consent_records');
            Schema::create('oauth_consent_records', static function (Blueprint $table): void {
                $table->uuid('id')->unique();
            });
        },
        'Missing primary index on [oauth_consent_records.id].',
    ],
    'missing restricted foreign key' => [
        static function (): void {
            $bindings = require __DIR__.'/../../../database/migrations/2026_12_02_100000_create_oauth_grant_bindings_table.php';
            $bindings->down();
            config()->set('mcp-oauth.migrations.client_organisation_trigger', false);
            $bindings->up();
            Schema::table('oauth_grant_bindings', static fn (Blueprint $table) => $table->dropForeign(['principal_id']));
        },
        'Missing restricted principal foreign key on [oauth_grant_bindings.principal_id].',
    ],
    'cascading ceiling foreign key' => [
        static function (): void {
            $bindings = require __DIR__.'/../../../database/migrations/2026_12_02_100000_create_oauth_grant_bindings_table.php';
            $bindings->down();
            config()->set('mcp-oauth.migrations.client_organisation_trigger', false);
            $bindings->up();
            Schema::table('oauth_grant_bindings', static function (Blueprint $table): void {
                $table->dropForeign(['ceiling_principal_id']);
                $table->foreign('ceiling_principal_id')->references('id')->on('principals')->cascadeOnDelete();
            });
        },
        'Missing restricted principal foreign key on [oauth_grant_bindings.ceiling_principal_id].',
    ],
])->group('schema-validation');

it('allows an off installation before any package table has been migrated', function (): void {
    $migrations = glob(__DIR__.'/../../../database/migrations/*.php');

    foreach (array_reverse($migrations) as $migration) {
        (require $migration)->down();
    }

    try {
        $this->artisan('mcp-oauth:check')->expectsOutput('OAuth: off')->assertSuccessful();
    } finally {
        foreach ($migrations as $migration) {
            (require $migration)->up();
        }
    }
});

it('keeps the readiness schema contract in step with every column and index in a fresh install', function (): void {
    $contract = require __DIR__.'/../../../database/schema/mcp-oauth.php';
    $expectedTables = $contract['tables'];
    $installedTables = array_filter(
        Schema::getTableListing(Schema::getCurrentSchemaName(), false),
        static fn (string $table): bool => str_starts_with($table, 'oauth_'),
    );
    expect(array_values($installedTables))->toEqualCanonicalizing(array_keys($expectedTables));

    foreach ($expectedTables as $table => $expected) {
        $columns = array_column(Schema::getColumns($table), 'nullable', 'name');
        expect($columns)->toEqual([...array_fill_keys(array_keys($expected['required']), false), ...array_fill_keys(array_keys($expected['nullable']), true)]);

        $indexes = ['primary' => [], 'unique' => [], 'indexes' => []];

        foreach (Schema::getIndexes($table) as $index) {
            $type = $index['primary'] ? 'primary' : ($index['unique'] ? 'unique' : 'indexes');
            $indexes[$type][] = implode(',', $index['columns']);
        }

        expect($indexes['primary'])->toBe([implode(',', $expected['primary'])])
            ->and($indexes['unique'])->toEqualCanonicalizing(array_map(static fn (array $columns): string => implode(',', $columns), $expected['unique']))
            ->and($indexes['indexes'])->toEqualCanonicalizing(array_map(static fn (array $columns): string => implode(',', $columns), $expected['indexes']));
    }
});

it('makes unreadable schema fail readiness without leaking driver details', function (): void {
    DB::connection()->beforeExecuting(static function (string $sql): void {
        if (str_contains($sql, 'oauth_grant_bindings') && preg_match('/pragma_table_xinfo|information_schema\.columns|pg_attribute/i', $sql) === 1) {
            $driverException = new PDOException('private driver details');
            (new ReflectionProperty(Exception::class, 'code'))->setValue($driverException, '42501');

            throw new QueryException('test', $sql, [], $driverException);
        }
    });

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('Unable to inspect [oauth_grant_bindings] (SQLSTATE 42501).')
        ->doesntExpectOutputToContain('private driver details')
        ->assertFailed();
});
