<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use LogicException;
use Qiick\McpOAuth\Models\OAuthAuthCodeExchange;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;

/**
 * Schema checks for the installed package tables.
 * Each test name cites the checklist id it proves.
 */

/**
 * @param  list<string>  $columns
 */
function tableHasUniqueIndexCovering(string $table, array $columns): bool
{
    foreach (Schema::getIndexes($table) as $index) {
        if (! ($index['unique'] ?? false)) {
            continue;
        }

        if (array_values($index['columns'] ?? []) === array_values($columns)) {
            return true;
        }
    }

    return false;
}

it('M3: oauth_client_metadata has every RFC 7591, CIMD, PAR/DPoP and retention column', function (): void {
    $requiredColumns = [
        'id', 'client_id', 'registration_source', 'spec_revision', 'application_type',
        'client_uri', 'logo_uri', 'tos_uri', 'policy_uri', 'contacts',
        'software_id', 'software_version', 'software_statement',
        'token_endpoint_auth_method', 'jwks_uri', 'jwks',
        'client_id_issued_at', 'first_authorized_at', 'client_secret_expires_at',
        'metadata_document_url', 'metadata_document_url_digest', 'metadata_document',
        'metadata_document_etag',
        'metadata_document_fetched_at', 'metadata_document_expires_at',
        'metadata_document_status', 'metadata_document_error',
        'require_pushed_authorization_requests', 'dpop_bound_access_tokens',
        'revoked_at', 'revocation_reason', 'retention_until',
        'metadata', 'schema_version', 'created_at', 'updated_at',
    ];

    expect(Schema::hasTable('oauth_client_metadata'))->toBeTrue();

    foreach ($requiredColumns as $column) {
        expect(Schema::hasColumn('oauth_client_metadata', $column))
            ->toBeTrue("missing oauth_client_metadata.{$column}");
    }

    expect(tableHasUniqueIndexCovering('oauth_client_metadata', ['client_id']))->toBeTrue()
        ->and(tableHasUniqueIndexCovering('oauth_client_metadata', ['metadata_document_url_digest']))->toBeTrue();
});

it('M3: token_endpoint_auth_method is nullable with no database default', function (): void {
    $column = collect(Schema::getColumns('oauth_client_metadata'))
        ->firstWhere('name', 'token_endpoint_auth_method');

    // MariaDB reports the SQL NULL default as the string "NULL".
    $default = $column['default'] ?? null;

    if (is_string($default) && strtoupper($default) === 'NULL') {
        $default = null;
    }

    expect($column)->not->toBeNull()
        ->and($column['nullable'] ?? null)->toBeTrue()
        ->and($default)->toBeNull();
});

it('M3: PAR and DPoP per-client flags default to false', function (): void {
    $row = OAuthClientMetadata::query()->create([
        'client_id' => (string) Str::uuid7(),
        'registration_source' => 'dcr',
        'token_endpoint_auth_method' => 'none',
    ]);

    $row->refresh();

    expect($row->require_pushed_authorization_requests)->toBeFalse()
        ->and($row->dpop_bound_access_tokens)->toBeFalse()
        ->and($row->schema_version)->toBe(1);

    $passportClient = (new Client)->forceFill(['id' => $row->client_id]);
    expect(OAuthClientMetadata::isRegisteredClient($passportClient))->toBeTrue()
        ->and(OAuthClientMetadata::isRegisteredClient($row->client_id))->toBeTrue();
});

it('M6: oauth_blocked_redirect_hosts has public_id, match_mode, expiry and schema_version', function (): void {
    $requiredColumns = [
        'id', 'public_id', 'host', 'host_original', 'match_mode', 'reason',
        'expires_at', 'metadata', 'schema_version', 'created_by',
        'created_at', 'updated_at',
    ];

    expect(Schema::hasTable('oauth_blocked_redirect_hosts'))->toBeTrue();

    foreach ($requiredColumns as $column) {
        expect(Schema::hasColumn('oauth_blocked_redirect_hosts', $column))
            ->toBeTrue("missing oauth_blocked_redirect_hosts.{$column}");
    }

    $host = OAuthBlockedRedirectHost::query()->create([
        'host' => 'evil.example',
    ]);
    expect($host->public_id)->toBeString();
    $host->refresh();

    expect($host->public_id)->toBeString()->not->toBeEmpty()
        ->and($host->match_mode)->toBe('host_and_subdomains')
        ->and($host->schema_version)->toBe(1)
        ->and($host->getRouteKeyName())->toBe('public_id');
});

it('preserves a supplied redirect block UUID and normalizes an empty one before insert', function (): void {
    $explicitId = (string) Str::uuid7();
    $explicit = OAuthBlockedRedirectHost::query()->create(['host' => 'explicit.example', 'public_id' => $explicitId]);
    $generated = OAuthBlockedRedirectHost::query()->create(['host' => 'empty.example', 'public_id' => '']);

    expect($explicit->public_id)->toBe($explicitId)
        ->and($generated->public_id)->toBeString()
        ->and(Str::isUuid($generated->public_id))->toBeTrue();
});

it('M7: package UUID tables mint UUID v7 ids and carry metadata plus schema_version', function (): void {
    $client = OAuthClientMetadata::query()->create([
        'client_id' => (string) Str::uuid7(),
        'registration_source' => 'admin',
        'token_endpoint_auth_method' => 'none',
        'metadata' => ['vendor' => 'test'],
    ]);
    $consent = OAuthConsentRecord::query()->create([
        'client_id' => $client->client_id,
        'user_identifier' => (string) Str::uuid7(),
        'decision' => 'denied',
        'redirect_uri' => 'https://app.example/cb',
        'redirect_host' => 'app.example',
        'requested_scopes' => ['mcp:use'],
        'metadata' => null,
    ]);

    $client->refresh();
    $consent->refresh();

    expect($client->id)->toMatch('/^[0-9a-f-]{36}$/i')
        ->and(hexdec(substr(str_replace('-', '', $client->id), 12, 1)))->toBe(7)
        ->and($client->metadata)->toBe(['vendor' => 'test'])
        ->and($client->schema_version)->toBe(1)
        ->and($consent->id)->toMatch('/^[0-9a-f-]{36}$/i')
        ->and(hexdec(substr(str_replace('-', '', $consent->id), 12, 1)))->toBe(7)
        ->and($consent->schema_version)->toBe(1)
        ->and(Schema::hasColumn('oauth_consent_records', 'updated_at'))->toBeFalse();
});

it('S4: oauth_consent_records is append-only evidence with every consent column', function (): void {
    $requiredColumns = [
        'id', 'client_id', 'user_identifier', 'grant_id', 'decision',
        'redirect_uri', 'redirect_host', 'resource', 'requested_scopes',
        'granted_scopes', 'role', 'resources', 'all_resources', 'attributes',
        'consent_version', 'locale', 'ip_address', 'user_agent', 'correlation_id', 'resource_scopes',
        'retention_until', 'metadata', 'schema_version', 'created_at',
    ];

    expect(Schema::hasTable('oauth_consent_records'))->toBeTrue();

    foreach ($requiredColumns as $column) {
        expect(Schema::hasColumn('oauth_consent_records', $column))
            ->toBeTrue("missing oauth_consent_records.{$column}");
    }

    expect(Schema::hasColumn('oauth_consent_records', 'updated_at'))->toBeFalse();
});

it('records the grant and organisation each authorization code was issued for', function (): void {
    expect(Schema::hasTable('oauth_auth_code_exchanges'))->toBeTrue()
        ->and(Schema::getColumnListing('oauth_auth_code_exchanges'))->toEqualCanonicalizing(['auth_code_id', 'grant_id', 'expires_at', 'user_identifier', 'organisation_id', 'metadata', 'schema_version', 'created_at']);
});

it('keeps package model insert fields and key behavior aligned with the create migrations', function (
    string $modelClass,
    array $generatedColumns,
    string $keyName,
    bool $isIncrementing,
    bool $hasManagedTimestamps,
): void {
    $model = new $modelClass;
    $expectedInsertFields = array_values(array_diff(Schema::getColumnListing($model->getTable()), $generatedColumns));

    expect($model->getFillable())->toEqualCanonicalizing($expectedInsertFields)
        ->and($model->getKeyName())->toBe($keyName)
        ->and($model->getIncrementing())->toBe($isIncrementing)
        ->and($model->usesTimestamps())->toBe($hasManagedTimestamps);
})->with([
    'client metadata' => [OAuthClientMetadata::class, ['id', 'created_at', 'updated_at'], 'id', false, true],
    'blocked redirect hosts' => [OAuthBlockedRedirectHost::class, ['id', 'created_at', 'updated_at'], 'id', true, true],
    'consent evidence' => [OAuthConsentRecord::class, ['id'], 'id', false, true],
    'consumed authorization codes' => [OAuthAuthCodeExchange::class, ['created_at', 'schema_version'], 'auth_code_id', false, true],
]);

it('hydrates package records with the documented types across database drivers', function (
    string $modelClass,
    array $jsonColumns,
    array $dateColumns,
    array $booleanColumns,
): void {
    $model = new $modelClass;
    $date = '2026-11-27 08:09:10';
    $model->setRawAttributes(
        array_fill_keys($jsonColumns, '{"example":"retained"}')
        + array_fill_keys($dateColumns, $date)
        + array_fill_keys($booleanColumns, '1')
        + ['schema_version' => '2'],
    );

    foreach ($jsonColumns as $column) {
        expect($model->getAttribute($column))->toBe(['example' => 'retained']);
    }

    foreach ($dateColumns as $column) {
        $attribute = $model->getAttribute($column);
        expect($attribute)->toBeInstanceOf(DateTimeInterface::class)
            ->and($attribute->format('Y-m-d H:i:s'))->toBe($date);
    }

    foreach ($booleanColumns as $column) {
        expect($model->getAttribute($column))->toBeTrue();
    }

    expect($model->getAttribute('schema_version'))->toBe(2);
})->with([
    'client metadata' => [
        OAuthClientMetadata::class,
        ['contacts', 'jwks', 'metadata_document', 'metadata'],
        ['client_id_issued_at', 'first_authorized_at', 'client_secret_expires_at',
            'metadata_document_fetched_at', 'metadata_document_expires_at', 'revoked_at', 'retention_until'],
        ['require_pushed_authorization_requests', 'dpop_bound_access_tokens', 'has_per_install_grants'],
    ],
    'blocked redirect hosts' => [OAuthBlockedRedirectHost::class, ['metadata'], ['expires_at'], []],
    'consent evidence' => [
        OAuthConsentRecord::class,
        ['requested_scopes', 'granted_scopes', 'resource_scopes', 'resources', 'attributes', 'metadata'],
        ['retention_until', 'created_at'],
        ['all_resources'],
    ],
    'consumed authorization codes' => [OAuthAuthCodeExchange::class, ['metadata'], ['expires_at', 'created_at'], []],
]);

it('M7: an auth-code exchange carries metadata and schema_version 1, keyed by the code id instead of a UUID', function (): void {
    OAuthAuthCodeExchange::query()->create(['auth_code_id' => 'code-1', 'grant_id' => (string) Str::uuid7()]);
    OAuthAuthCodeExchange::query()->create([
        'auth_code_id' => 'code-2',
        'grant_id' => (string) Str::uuid7(),
        'metadata' => ['vendor' => 'test'],
    ]);

    $plain = OAuthAuthCodeExchange::query()->findOrFail('code-1');
    $withMetadata = OAuthAuthCodeExchange::query()->findOrFail('code-2');

    expect($plain->metadata)->toBeNull()
        ->and($plain->schema_version)->toBe(1)
        ->and($withMetadata->metadata)->toBe(['vendor' => 'test']);
});

it('keeps the auth-code exchange on the Passport connection, with the code row it records', function (): void {
    config()->set('passport.connection', 'passport-tenant');

    expect((new OAuthAuthCodeExchange)->getConnectionName())->toBe('passport-tenant');

    config()->set('passport.connection', null);

    expect((new OAuthAuthCodeExchange)->getConnectionName())->toBeNull();
});

it('creates the tables its Passport-connection models use on passport.connection (B2)', function (string $migrationFile, string $table): void {
    // Passport on its own database: the package tables its models read beside Passport's rows must live there too.
    config()->set('database.connections.passport_second', [
        'driver' => 'sqlite',
        'database' => ':memory:',
        'prefix' => '',
        'foreign_key_constraints' => true,
    ]);
    $previousPassport = config('passport.connection');
    config()->set('passport.connection', 'passport_second');
    $migration = require __DIR__.'/../../../database/migrations/'.$migrationFile;

    // The migrator runs a migration on the connection the migration names, as `php artisan migrate` does.
    try {
        (fn (object $migrationToRun) => $this->runMigration($migrationToRun, 'up'))->call(app('migrator'), $migration);
        expect(Schema::connection('passport_second')->hasTable($table))->toBeTrue();
    } finally {
        config()->set('passport.connection', $previousPassport);
    }
})->with([
    'client metadata' => ['2026_11_22_100000_create_oauth_client_metadata_table.php', 'oauth_client_metadata'],
    'auth-code exchanges' => ['2026_11_23_100300_create_oauth_auth_code_exchanges_table.php', 'oauth_auth_code_exchanges'],
]);

it('provides storage for validated CIMD client metadata', function (): void {
    expect(Schema::hasColumn('oauth_client_metadata', 'metadata_document_url'))->toBeTrue()
        ->and(Schema::hasColumn('oauth_client_metadata', 'metadata_document_url_digest'))->toBeTrue();
});

it('loads core migrations by default and keeps the mcp-oauth-migrations publish tag', function (): void {
    $providerSource = file_get_contents(
        dirname(__DIR__, 3).'/src/Laravel/McpOAuthServiceProvider.php',
    );

    expect(config('mcp-oauth.migrations.load'))->toBeTrue()
        ->and($providerSource)->toContain('loadMigrationsFrom')
        ->and($providerSource)->toContain('mcp-oauth.migrations.load')
        ->and($providerSource)->toContain("'mcp-oauth-migrations'")
        ->and($providerSource)->toContain('publishesMigrations');

    $migrator = app('migrator');
    $packageMigrationsPath = realpath(dirname(__DIR__, 3).'/database/migrations');

    expect($packageMigrationsPath)->not->toBeFalse()
        ->and(collect($migrator->paths())->map(realpath(...))->contains($packageMigrationsPath))->toBeTrue();
});

/**
 * @return list<string>
 */
function tableNamesCreatedByMigrationsIn(string $directory): array
{
    $tableNames = [];

    foreach (glob($directory.'/*.php') ?: [] as $migrationFile) {
        $source = file_get_contents($migrationFile) ?: '';

        if (preg_match_all("/Schema::create\\('([^']+)'/", $source, $matches) === false) {
            continue;
        }

        foreach ($matches[1] as $tableName) {
            $tableNames[] = $tableName;
        }
    }

    return array_values(array_unique($tableNames));
}

it('S9: no package table name collides with any Passport 13 table', function (): void {
    $packageMigrationsDirectory = dirname(__DIR__, 3).'/database/migrations';
    $packageTables = tableNamesCreatedByMigrationsIn($packageMigrationsDirectory);
    $passportTables = tableNamesCreatedByMigrationsIn(
        dirname(__DIR__, 3).'/vendor/laravel/passport/database/migrations',
    );
    $reservedPassportTables = array_values(array_unique([
        ...$passportTables,
        'oauth_personal_access_clients',
    ]));

    expect($packageTables)->not->toBeEmpty()
        ->and($passportTables)->not->toBeEmpty()
        ->and(array_intersect($packageTables, $reservedPassportTables))->toBe([]);

    foreach ($packageTables as $table) {
        expect(Schema::hasTable($table))->toBeTrue();
    }

    foreach ($reservedPassportTables as $table) {
        expect(Schema::hasTable($table))->toBeFalse("must not create Passport table {$table}");
    }

    $alteredPassportTables = [];
    $indexMigration = '2026_12_23_100000_add_client_id_indexes_to_passport_token_tables.php';

    foreach (glob($packageMigrationsDirectory.'/*.php') ?: [] as $migrationFile) {
        $source = file_get_contents($migrationFile) ?: '';

        // The one exception names the tables through Passport's models, and may only index them.
        if (basename($migrationFile) === $indexMigration) {
            preg_match_all('/\$table->(\w+)\(/', $source, $blueprintCalls);
            expect($blueprintCalls[1])->toBe(['index', 'dropIndex'])
                ->and($source)->not->toContain('statement(');

            continue;
        }

        expect($source)->not->toMatch('/Passport::\w+\(\)->getTable\(\)|Schema::table\(\$/', basename($migrationFile));

        if (preg_match_all("/Schema::table\\('([^']+)'/", $source, $matches) === false) {
            continue;
        }

        foreach ($matches[1] as $tableName) {
            if (in_array($tableName, $reservedPassportTables, true)) {
                $alteredPassportTables[] = $tableName;
            }
        }
    }

    expect($alteredPassportTables)->toBe([]);
});

it('S4: oauth_consent_records Eloquent model refuses update and delete', function (): void {
    $grantId = (string) Str::uuid7();
    $consent = OAuthConsentRecord::query()->create([
        'client_id' => (string) Str::uuid7(),
        'user_identifier' => (string) Str::uuid7(),
        'grant_id' => $grantId,
        'decision' => 'approved',
        'redirect_uri' => 'https://app.example/cb',
        'redirect_host' => 'app.example',
        'requested_scopes' => ['mcp:use'],
        'created_at' => now(),
    ]);

    expect(OAuthConsentRecord::redirectHostOfGrant($grantId))->toBe('app.example')
        ->and(fn () => $consent->update(['decision' => 'denied']))
        ->toThrow(LogicException::class)
        ->and(fn () => $consent->delete())
        ->toThrow(LogicException::class);
});

it('installs using the auto-loaded package migrations in the default README steps', function (): void {
    $readme = file_get_contents(__DIR__.'/../../../README.md');
    expect($readme)->toBeString();
    $installSteps = substr($readme, (int) strpos($readme, 'composer require'));
    $installSteps = substr($installSteps, 0, (int) strpos($installSteps, '```'));

    expect($installSteps)->toContain('php artisan vendor:publish --tag=passport-migrations')
        ->not->toContain('--tag=mcp-oauth-migrations');
});
