<?php

declare(strict_types=1);

use Illuminate\Database\MySqlConnection;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\McpOAuth\Internal\ExactTextColumnExpression;
use Qiick\McpOAuth\Models\OAuthAuthCodeExchange;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;

/*
 * Column types frozen at the first stable release (pre-RC decisions of
 * 2026-11-30): no MySQL TIMESTAMP (it ends in 2038 and converts through the
 * session time zone), no database-default created_at, and identifiers that
 * compare byte for byte on every engine of the matrix.
 */

const PACKAGE_TABLES = ['oauth_client_metadata', 'oauth_blocked_redirect_hosts', 'oauth_consent_records', 'oauth_auth_code_exchanges', 'oauth_grant_bindings', 'oauth_signing_keys', 'oauth_pending_revocations', 'oauth_pending_authorization_subjects'];

it('declares no TIMESTAMP column or database clock default in a package migration', function (): void {
    foreach (glob(dirname(__DIR__, 3).'/database/migrations/*.php') as $migration) {
        $source = (string) file_get_contents($migration);

        expect($source)->not->toMatch('/->timestamps?(Tz)?\(/', basename($migration))
            ->and($source)->not->toContain('useCurrent', basename($migration));
    }
});

it('stores every package date as DATETIME, never TIMESTAMP, on this engine', function (): void {
    $dateTimeColumnCount = 0;

    foreach (PACKAGE_TABLES as $table) {
        foreach (Schema::getColumns($table) as $column) {
            $isDateColumn = str_ends_with($column['name'], '_at') || str_ends_with($column['name'], '_until');

            if (! $isDateColumn) {
                continue;
            }

            $dateTimeColumnCount++;
            $type = strtolower((string) $column['type']);
            // PostgreSQL maps both to `timestamp without time zone`, which has no 2038 limit.
            $isMySqlTimestamp = DB::connection() instanceof MySqlConnection && str_starts_with($type, 'timestamp');

            expect($isMySqlTimestamp)
                ->toBeFalse("{$table}.{$column['name']} is {$type}")
                // MariaDB reports a nullable column's absent default as the string 'NULL'.
                ->and(in_array($column['default'], [null, 'NULL'], true))->toBeTrue("{$table}.{$column['name']} has a database default");
        }
    }

    expect($dateTimeColumnCount)->toBe(23);
});

it('writes created_at in UTC from PHP whatever the PHP time zone is', function (): void {
    $timeZone = date_default_timezone_get();
    config()->set('app.timezone', 'Pacific/Auckland');
    date_default_timezone_set('Pacific/Auckland');

    try {
        $this->travelTo(Carbon::parse('2026-11-30 09:15:42', 'UTC'));
        $consent = OAuthConsentRecord::query()->create([
            'client_id' => (string) Str::uuid(),
            'decision' => 'denied',
            'requested_scopes' => ['mcp:use'],
        ]);
        OAuthAuthCodeExchange::query()->create([
            'auth_code_id' => 'utc-code', 'grant_id' => (string) Str::uuid(),
            'expires_at' => new DateTimeImmutable('2026-11-30T22:17:42+13:00'),
        ]);
        $host = OAuthBlockedRedirectHost::query()->create(['host' => 'utc.example', 'expires_at' => '2026-11-30T22:17:42+13:00']);
        $metadata = OAuthClientMetadata::query()->create(['client_id' => (string) Str::uuid(), 'registration_source' => 'dcr']);
        $metadata->update(['revoked_at' => now()]);

        expect($metadata->freshTimestamp()->getTimezone()->getName())->toBe('UTC')
            ->and($metadata->fresh()?->getAttribute('revoked_at')->toIso8601String())->toBe('2026-11-30T09:15:42+00:00')
            ->and(DB::table('oauth_client_metadata')->value('created_at'))->toStartWith('2026-11-30 09:15:42')
            ->and(DB::table('oauth_client_metadata')->value('updated_at'))->toStartWith('2026-11-30 09:15:42')
            ->and(DB::table('oauth_blocked_redirect_hosts')->value('created_at'))->toStartWith('2026-11-30 09:15:42')
            ->and($host->fresh()?->getAttribute('expires_at')->toIso8601String())->toBe('2026-11-30T09:17:42+00:00')
            ->and(DB::table('oauth_auth_code_exchanges')->value('expires_at'))->toStartWith('2026-11-30 09:17:42');

        expect(DB::table('oauth_consent_records')->where('id', $consent->id)->value('created_at'))->toStartWith('2026-11-30 09:15:42')
            ->and(DB::connection((new OAuthAuthCodeExchange)->getConnectionName())->table('oauth_auth_code_exchanges')->where('auth_code_id', 'utc-code')->value('created_at'))->toStartWith('2026-11-30 09:15:42');
    } finally {
        date_default_timezone_set($timeZone);
    }
});

it('compares identifiers byte for byte: case and trailing spaces stay distinct', function (): void {
    $grantId = (string) Str::uuid();

    foreach (['Code-A', 'code-a', 'code-a '] as $authCodeId) {
        OAuthAuthCodeExchange::query()->create(['auth_code_id' => $authCodeId, 'grant_id' => $grantId, 'user_identifier' => strtolower($authCodeId) === $authCodeId ? 'user-a' : 'User-A']);
    }

    foreach (['req-A', 'req-a', 'req-a '] as $correlationId) {
        OAuthConsentRecord::query()->create([
            'client_id' => (string) Str::uuid(),
            'user_identifier' => $correlationId === 'req-a ' ? 'user-a ' : 'user-a',
            'decision' => 'denied',
            'requested_scopes' => ['mcp:use'],
            'correlation_id' => $correlationId,
        ]);
    }

    foreach (['Evil.example', 'evil.example', 'evil.example '] as $host) {
        DB::table('oauth_blocked_redirect_hosts')->insert(['public_id' => (string) Str::uuid(), 'host' => $host, 'created_at' => now('UTC'), 'updated_at' => now('UTC')]);
    }

    expect(DB::table('oauth_blocked_redirect_hosts')->count())->toBe(3)
        ->and(DB::table('oauth_blocked_redirect_hosts')->where('host', 'evil.example')->count())->toBe(1)
        ->and(OAuthAuthCodeExchange::query()->count())->toBe(3)
        ->and(OAuthAuthCodeExchange::query()->whereKey('code-a')->pluck('auth_code_id')->all())->toBe(['code-a'])
        ->and(OAuthAuthCodeExchange::query()->where('user_identifier', 'User-A')->pluck('auth_code_id')->all())->toBe(['Code-A'])
        ->and(OAuthConsentRecord::query()->where('correlation_id', 'req-a')->count())->toBe(1)
        ->and(OAuthConsentRecord::query()->where('user_identifier', 'user-a')->count())->toBe(2);
});

it('gives identifier columns the binary NO PAD collation on MySQL and MariaDB', function (): void {
    $connection = DB::connection();

    if (! $connection instanceof MySqlConnection) {
        expect($connection->getDriverName())->toBeIn(['sqlite', 'pgsql']);

        return;
    }

    $expectedCollation = $connection->isMaria() ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin';
    $collations = [];

    foreach ([
        'oauth_consent_records' => ['user_identifier', 'correlation_id'],
        'oauth_auth_code_exchanges' => ['auth_code_id', 'user_identifier'],
        'oauth_blocked_redirect_hosts' => ['host'],
        'oauth_client_metadata' => ['metadata_document_url_digest'],
    ] as $table => $columnNames) {
        foreach (Schema::getColumns($table) as $column) {
            if (in_array($column['name'], $columnNames, true)) {
                $collations["{$table}.{$column['name']}"] = $column['collation'];
            }
        }
    }

    expect($collations)->toBe([
        'oauth_consent_records.user_identifier' => $expectedCollation,
        'oauth_consent_records.correlation_id' => $expectedCollation,
        'oauth_auth_code_exchanges.auth_code_id' => $expectedCollation,
        'oauth_auth_code_exchanges.user_identifier' => $expectedCollation,
        'oauth_blocked_redirect_hosts.host' => $expectedCollation,
        'oauth_client_metadata.metadata_document_url_digest' => $expectedCollation,
    ]);
});

it('holds a fleet request id of 128 characters in correlation_id', function (): void {
    $requestId = str_repeat('r', 128);
    $consent = OAuthConsentRecord::query()->create([
        'client_id' => (string) Str::uuid(),
        'decision' => 'denied',
        'requested_scopes' => ['mcp:use'],
        'correlation_id' => $requestId,
    ]);

    expect(DB::table('oauth_consent_records')->where('id', $consent->id)->value('correlation_id'))->toBe($requestId);
});

it('requires created_at and updated_at on the tables that have both', function (): void {
    $nullableTimestamps = [];

    foreach (['oauth_client_metadata', 'oauth_blocked_redirect_hosts'] as $table) {
        foreach (Schema::getColumns($table) as $column) {
            if (in_array($column['name'], ['created_at', 'updated_at'], true) && $column['nullable']) {
                $nullableTimestamps[] = "{$table}.{$column['name']}";
            }
        }
    }

    expect($nullableTimestamps)->toBe([]);
});

it('indexes the organisation of a consent record', function (): void {
    $indexedColumns = array_map(static fn (array $index): array => $index['columns'], Schema::getIndexes('oauth_consent_records'));

    expect($indexedColumns)->toContain(['organisation_id', 'user_identifier']);
});

it('uses an exact textual Passport binding comparison for each dialect', function (string $engine, string $suffix): void {
    $grammar = DB::connection()->getQueryGrammar();
    $column = 'credential.binding_key';

    expect((new ExactTextColumnExpression($column, $engine))->getValue($grammar))
        ->toBe('cast('.$grammar->wrap($column).$suffix);
})->with([
    ['mariadb', ' as char character set utf8mb4) collate utf8mb4_nopad_bin'],
    ['mysql', ' as char character set utf8mb4) collate utf8mb4_0900_bin'],
    ['sqlite', ' as text) collate binary'],
    ['pgsql', ' as text) collate "C"'],
    ['other', ' as text)'],
]);

it('normalizes numeric timestamps and rejects unsupported values in package dates', function (): void {
    $metadata = new OAuthClientMetadata;
    expect($metadata->fromDateTime(1_800_000_000))->toBe('2027-01-15 08:00:00')
        ->and(fn () => $metadata->fromDateTime(['unexpected']))->toThrow(InvalidArgumentException::class, 'An OAuth date must be');
});
