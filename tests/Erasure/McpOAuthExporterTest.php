<?php

declare(strict_types=1);

/*
 * Export conformance for McpOAuthExporter (fleet F37), in the style of the
 * erasure suite E1–E14: the exporter reads what the eraser erases, with the
 * same fixture. X1 same stores and rows, X2 read-only, X3 JSON shape,
 * X4 no credentials, X5 only the subject, X6 trust boundary.
 */

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Laravel\Passport\AuthCode;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Laravel\Passport\RefreshToken;
use Laravel\Passport\Token;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Exceptions\AmbiguousSubjectAttributionException;
use Qiick\McpOAuth\Export\McpOAuthExporter;
use Qiick\McpOAuth\Internal\KeysetPages;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Tests\Support\TestUser;
use Qiick\Standards\Erasure\Support\ErasureFixture;
use Qiick\Standards\Erasure\Support\ErasurePerson;

foreach (glob(__DIR__.'/Support/*.php') as $supportFile) {
    require_once $supportFile;
}

function exporterFixture(): ErasureFixture
{
    return require __DIR__.'/fixture.php';
}

/** @return array<string, list<array<string, mixed>>> every fixture table's rows */
function exporterSnapshot(ErasureFixture $fixture): array
{
    $snapshot = [];

    foreach (array_keys($fixture->tables()) as $table) {
        $snapshot[$table] = DB::table($table)->get()->map(static fn (object $row): array => (array) $row)->sortBy(static fn (array $row): string => json_encode($row, JSON_THROW_ON_ERROR))->values()->all();
    }

    return $snapshot;
}

/** @return array{ErasureFixture, ErasurePerson, ErasurePerson} */
function seededSubjectAndBystander(): array
{
    $fixture = exporterFixture();
    $subject = $fixture->makePerson();
    $fixture->seed($subject, null);
    $bystander = $fixture->makePerson();
    $fixture->seed($bystander, null);

    return [$fixture, $subject, $bystander];
}

it('X1 exports every store the eraser erases, with the rows it would change', function (): void {
    [, $subject] = seededSubjectAndBystander();

    $export = app(McpOAuthExporter::class)->export($subject->userId, $subject->userPublicId, $subject->publicIds);
    $report = app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::ANONYMISE, isDryRun: true));

    $tableStores = array_filter($report->stores, static fn (string $store): bool => ! str_contains($store, ':'), ARRAY_FILTER_USE_KEY);

    expect(array_keys($export))->toEqualCanonicalizing(array_keys($tableStores));

    foreach ($tableStores as $store => $counts) {
        expect(count($export[$store]['rows']))->toBe($counts['deleted'] + $counts['anonymised'], $store)
            ->and($export[$store]['rows'])->not->toBe([], $store);
    }
});

it('X2 writes nothing and only reads', function (): void {
    [$fixture, $subject] = seededSubjectAndBystander();
    $before = exporterSnapshot($fixture);
    $statements = [];
    DB::listen(static function (QueryExecuted $query) use (&$statements): void {
        $statements[] = strtolower(ltrim($query->sql));
    });

    app(McpOAuthExporter::class)->export($subject->userId, $subject->userPublicId, $subject->publicIds);

    expect($statements)->not->toBe([])
        // Besides reads, only the snapshot's isolation level (MySQL, MariaDB and PostgreSQL).
        ->and(array_filter($statements, static fn (string $sql): bool => ! str_starts_with($sql, 'select') && $sql !== 'set transaction isolation level repeatable read'))->toBe([])
        ->and(exporterSnapshot($fixture))->toBe($before);
});

it('X3 returns plain JSON-encodable rows with a basis per store', function (): void {
    [, $subject] = seededSubjectAndBystander();

    $export = app(McpOAuthExporter::class)->export($subject->userId, $subject->userPublicId, $subject->publicIds);

    expect(json_decode(json_encode($export, JSON_THROW_ON_ERROR), true, flags: JSON_THROW_ON_ERROR))->toBe($export)
        ->and(array_map(static fn (array $store): string => $store['basis'], $export))->toBe([
            'oauth_auth_code_exchanges' => 'observed',
            'oauth_refresh_tokens' => 'observed',
            'oauth_auth_codes' => 'observed',
            'oauth_access_tokens' => 'observed',
            'oauth_blocked_redirect_hosts' => 'observed',
            'oauth_pending_revocations' => 'observed',
            'oauth_grant_bindings' => 'observed',
            'oauth_consent_records' => 'observed',
        ]);

    foreach ($export as $store) {
        foreach ($store['rows'] as $row) {
            foreach ($row as $value) {
                expect($value === null || is_scalar($value))->toBeTrue();
            }
        }
    }
});

it('X4 leaves out credential ids, internal user keys and the grant binding', function (): void {
    [, $subject] = seededSubjectAndBystander();
    $credentialIds = [
        ...DB::table('oauth_auth_codes')->where('user_id', $subject->userId)->pluck('id')->all(),
        ...DB::table('oauth_access_tokens')->where('user_id', $subject->userId)->pluck('id')->all(),
        ...DB::table('oauth_refresh_tokens')->pluck('id')->all(),
    ];

    $export = app(McpOAuthExporter::class)->export($subject->userId, $subject->userPublicId, $subject->publicIds);
    $exportJson = json_encode($export, JSON_THROW_ON_ERROR);

    expect($credentialIds)->toHaveCount(4);

    foreach ($credentialIds as $credentialId) {
        expect($exportJson)->not->toContain($credentialId);
    }

    foreach ($export as $table => $store) {
        foreach ($store['rows'] as $row) {
            expect(array_keys($row))->not->toContain('user_id', 'user_identifier', 'created_by', 'auth_code_id', 'access_token_id', 'grant_binding_id', 'schema_version');

            if ($table !== 'oauth_consent_records') {
                // Consent rows carry their own public UUID; every other id is a credential or internal key.
                expect(array_keys($row))->not->toContain('id', 'secret');
            }
        }
    }
});

it('X5 exports only the subject, never a bystander', function (): void {
    [, $subject, $bystander] = seededSubjectAndBystander();

    $exportJson = json_encode(
        app(McpOAuthExporter::class)->export($subject->userId, $subject->userPublicId, $subject->publicIds),
        JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
    );

    foreach ([$subject->publicIds[1], ...$subject->identifiers, ...$subject->otherPersonalValues] as $subjectValue) {
        expect($exportJson)->toContain($subjectValue);
    }

    $subjectValues = [...$subject->publicIds, ...$subject->identifiers, ...$subject->otherPersonalValues];

    // The fixture draws IP addresses from a small range: the two people may share
    // one, and 203.0.113.20 is a prefix of 203.0.113.205, so match whole values.
    foreach (array_diff([...$bystander->publicIds, ...$bystander->identifiers, ...$bystander->otherPersonalValues], $subjectValues) as $bystanderValue) {
        expect($exportJson)->not->toMatch('/(?<![0-9A-Za-z.])'.preg_quote($bystanderValue, '/').'(?![0-9A-Za-z])/');
    }
});

it('X5 finds the grant evidence by public id after the user key was unlinked', function (): void {
    [, $subject] = seededSubjectAndBystander();
    DB::table('oauth_consent_records')->where('user_identifier', $subject->userId)->update(['user_identifier' => null]);
    DB::table('oauth_auth_code_exchanges')->where('user_identifier', $subject->userId)->update(['user_identifier' => null]);

    $withGrant = app(McpOAuthExporter::class)->export('0', $subject->userPublicId, [$subject->publicIds[1]]);
    $withoutGrant = app(McpOAuthExporter::class)->export('0', $subject->userPublicId);

    expect($withGrant['oauth_consent_records']['rows'])->toHaveCount(1)
        ->and($withGrant['oauth_auth_code_exchanges']['rows'])->toHaveCount(1)
        ->and($withoutGrant['oauth_consent_records']['rows'])->toBe([])
        ->and($withoutGrant['oauth_auth_code_exchanges']['rows'])->toBe([]);
});

it('X6 refuses malformed input and organisation scope like the eraser', function (Closure $export, string $exception, string $message): void {
    expect($export)->toThrow($exception, $message);
})->with([
    'user public id' => [static fn () => app(McpOAuthExporter::class)->export('1', 'not-a-uuid'), InvalidArgumentException::class, 'Invalid MCP OAuth export user public identifier.'],
    'grant public id' => [static fn () => app(McpOAuthExporter::class)->export('1', (string) Str::uuid(), [(string) Str::uuid(), 'nope']), InvalidArgumentException::class, 'Invalid MCP OAuth export public identifier.'],
    'non-string grant id' => [static fn () => app(McpOAuthExporter::class)->export('1', (string) Str::uuid(), [42]), InvalidArgumentException::class, 'Invalid MCP OAuth export public identifier.'],
    'organisation' => [static fn () => app(McpOAuthExporter::class)->export('1', (string) Str::uuid(), organisationId: 'invalid'), InvalidArgumentException::class, 'Invalid MCP OAuth export organisation identifier.'],
]);

it('formats a consent row with exact columns, booleans and RFC 3339 UTC instants', function (): void {
    $this->travelTo(Carbon::parse('2026-11-30 09:15:42', 'UTC'));
    $user = TestUser::query()->create();
    $userId = (string) $user->getKey();
    $grantId = (string) Str::uuid();
    $consent = OAuthConsentRecord::query()->create([
        'client_id' => $clientId = (string) Str::uuid(),
        'user_identifier' => $userId,
        'grant_id' => $grantId,
        'decision' => 'approved',
        'redirect_uri' => 'https://client.example.test/callback',
        'redirect_host' => 'client.example.test',
        'client_name' => 'Acme Notes',
        'metadata_document_host' => 'client.example.test',
        'requested_scopes' => ['mcp:use'],
        'all_resources' => true,
        'correlation_id' => 'req-'.$grantId,
        'retention_until' => now()->addDays(3),
    ]);

    $export = app(McpOAuthExporter::class)->export($userId, (string) Str::uuid());

    expect($export['oauth_consent_records']['rows'])->toBe([[
        'id' => $consent->id,
        'client_id' => $clientId,
        'grant_id' => $grantId,
        'organisation_id' => null,
        'principal_id' => null,
        'decision' => 'approved',
        'redirect_uri' => 'https://client.example.test/callback',
        'redirect_host' => 'client.example.test',
        'client_name' => 'Acme Notes',
        'metadata_document_host' => 'client.example.test',
        'resource' => null,
        'resource_scopes' => null,
        'requested_scopes' => '["mcp:use"]',
        'granted_scopes' => null,
        'role' => null,
        'resources' => null,
        'all_resources' => true,
        'attributes' => null,
        'consent_version' => null,
        'locale' => null,
        'ip_address' => null,
        'user_agent' => null,
        'correlation_id' => 'req-'.$grantId,
        'retention_until' => '2026-12-03T09:15:42Z',
        'metadata' => null,
        'created_at' => '2026-11-30T09:15:42Z',
    ]])->and($export['oauth_blocked_redirect_hosts']['rows'])->toBe([]);
});

it('formats every credential row with its booleans and RFC 3339 UTC instants', function (): void {
    [, $subject] = seededSubjectAndBystander();
    $grantId = $subject->publicIds[1];
    $passportTime = static fn (string $utc): string => Carbon::parse($utc, 'UTC')
        ->setTimezone(date_default_timezone_get())->toDateTimeString();
    DB::table('oauth_refresh_tokens')->update(['revoked' => true, 'expires_at' => $passportTime('2027-01-02 03:04:05')]);
    DB::table('oauth_auth_codes')->update(['expires_at' => $passportTime('2027-01-02 03:04:06')]);
    DB::table('oauth_access_tokens')->update([
        'created_at' => $passportTime('2026-11-01 01:02:03'),
        'updated_at' => $passportTime('2026-11-02 01:02:03'),
        'expires_at' => $passportTime('2026-11-03 01:02:03'),
    ]);
    DB::table('oauth_auth_code_exchanges')->update(['expires_at' => '2026-12-01 05:06:07', 'created_at' => '2026-11-30 05:06:07']);
    DB::table('oauth_grant_bindings')->where('grant_id', $grantId)->update([
        'created_at' => '2026-11-30 05:00:00', 'revoked_at' => '2026-12-01 07:00:00', 'expires_at' => '2027-01-02 07:00:00',
    ]);
    $authCode = DB::table('oauth_auth_codes')->where('user_id', $subject->userId)->sole();
    $accessToken = DB::table('oauth_access_tokens')->where('user_id', $subject->userId)->sole();
    $exchange = DB::table('oauth_auth_code_exchanges')->where('user_identifier', $subject->userId)->sole();
    $binding = DB::table('oauth_grant_bindings')->where('grant_id', $grantId)->sole();

    $export = app(McpOAuthExporter::class)->export($subject->userId, $subject->userPublicId, $subject->publicIds);

    expect($export['oauth_refresh_tokens']['rows'])->toBe([['revoked' => true, 'expires_at' => '2027-01-02T03:04:05Z', 'client_registered' => true]])
        ->and($export['oauth_auth_codes']['rows'])->toBe([[
            'client_id' => $authCode->client_id,
            'scopes' => $authCode->scopes,
            'revoked' => true,
            'expires_at' => '2027-01-02T03:04:06Z',
            'client_registered' => true,
        ]])
        ->and($export['oauth_access_tokens']['rows'])->toBe([[
            'client_id' => $accessToken->client_id,
            'name' => $subject->identifiers[2],
            'scopes' => $accessToken->scopes,
            'revoked' => false,
            'created_at' => '2026-11-01T01:02:03Z',
            'updated_at' => '2026-11-02T01:02:03Z',
            'expires_at' => '2026-11-03T01:02:03Z',
            'audience' => $accessToken->audience,
            'client_registered' => true,
        ]])
        ->and($export['oauth_auth_code_exchanges']['rows'])->toBe([[
            'grant_id' => $grantId,
            'organisation_id' => null,
            'expires_at' => '2026-12-01T05:06:07Z',
            'metadata' => $exchange->metadata,
            'created_at' => '2026-11-30T05:06:07Z',
        ]])
        ->and($export['oauth_grant_bindings']['rows'])->toBe([[
            'grant_id' => $grantId,
            'client_id' => $binding->client_id,
            'organisation_id' => null,
            'principal_id' => $binding->principal_id,
            'ceiling_principal_id' => $binding->ceiling_principal_id,
            'created_at' => '2026-11-30T05:00:00Z',
            'revoked_at' => '2026-12-01T07:00:00Z',
            'expires_at' => '2027-01-02T07:00:00Z',
            'revocation_reason' => $binding->revocation_reason,
            'metadata' => $binding->metadata,
        ]]);
});

it('refuses to export when a store uses another connection', function (): void {
    config(['database.connections.export_split' => ['driver' => 'sqlite', 'database' => ':memory:']]);
    $tokenModel = Passport::tokenModel();

    try {
        Passport::useTokenModel((new class extends Token
        {
            protected $connection = 'export_split';
        })::class);

        expect(fn () => app(McpOAuthExporter::class)->export('1', (string) Str::uuid()))
            ->toThrow(LogicException::class, 'MCP OAuth export requires its stores to share a database connection.');
    } finally {
        Passport::useTokenModel($tokenModel);
        DB::purge('export_split');
    }
});

it('exports a host block the person authored as a reference only, without its values', function (): void {
    $this->travelTo(Carbon::parse('2026-11-30 10:11:12', 'UTC'));
    [, $subject] = seededSubjectAndBystander();
    $block = DB::table('oauth_blocked_redirect_hosts')->where('created_by', $subject->userId)->sole();

    $export = app(McpOAuthExporter::class)->export($subject->userId, $subject->userPublicId, $subject->publicIds);
    $blockJson = json_encode($export['oauth_blocked_redirect_hosts'], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

    expect($export['oauth_blocked_redirect_hosts'])->toBe([
        'basis' => 'observed',
        'rows' => [['public_id' => $block->public_id, 'created_at' => '2026-11-30T10:11:12Z', 'action' => 'created']],
    ])->and($blockJson)->not->toContain($block->host)
        ->and($blockJson)->not->toContain((string) $block->reason)
        ->and($blockJson)->not->toContain($subject->identifiers[0]);
});

it('refuses to export when the package tables on passport.connection use another connection', function (): void {
    config([
        'database.connections.export_passport_split' => ['driver' => 'sqlite', 'database' => ':memory:'],
        'passport.connection' => 'export_passport_split',
    ]);
    $models = [Passport::authCodeModel(), Passport::tokenModel(), Passport::refreshTokenModel(), Passport::clientModel()];

    try {
        // Passport's own models stay on the default connection; only the package's
        // code exchanges and client metadata follow passport.connection.
        Passport::useClientModel((new class extends Client
        {
            public function getConnectionName(): ?string
            {
                return config('database.default');
            }
        })::class);
        Passport::useAuthCodeModel((new class extends AuthCode
        {
            public function getConnectionName(): ?string
            {
                return config('database.default');
            }
        })::class);
        Passport::useTokenModel((new class extends Token
        {
            public function getConnectionName(): ?string
            {
                return config('database.default');
            }
        })::class);
        Passport::useRefreshTokenModel((new class extends RefreshToken
        {
            public function getConnectionName(): ?string
            {
                return config('database.default');
            }
        })::class);

        expect(fn () => app(McpOAuthExporter::class)->export('1', (string) Str::uuid()))
            ->toThrow(LogicException::class, 'MCP OAuth export requires its stores to share a database connection.');
    } finally {
        [$authCodeModel, $tokenModel, $refreshTokenModel, $clientModel] = $models;
        Passport::useClientModel($clientModel);
        Passport::useAuthCodeModel($authCodeModel);
        Passport::useTokenModel($tokenModel);
        Passport::useRefreshTokenModel($refreshTokenModel);
        config(['passport.connection' => null]);
        DB::purge('export_passport_split');
    }
});

it('exports from a renamed Passport token table and never matches a user key that differs only in case', function (): void {
    Schema::dropIfExists('product_access_tokens');
    Schema::create('product_access_tokens', function (Blueprint $table): void {
        $table->string('id', 100)->primary();
        $userId = $table->string('user_id', 64)->nullable()->index();
        $table->uuid('client_id');
        $table->string('name')->nullable();
        $table->text('scopes')->nullable();
        $table->boolean('revoked');
        $table->dateTime('created_at')->nullable();
        $table->dateTime('updated_at')->nullable();
        $table->dateTime('expires_at')->nullable();

        // A case-exact column, as a product with string user keys would declare it.
        $connection = Schema::getConnection();

        if ($connection instanceof MySqlConnection) {
            $userId->collation($connection->isMaria() ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin');
        }
    });
    $tokenModel = Passport::tokenModel();
    $clientId = (string) Str::uuid();
    DB::table('oauth_client_metadata')->insert(['id' => (string) Str::uuid(), 'client_id' => $clientId, 'registration_source' => 'dcr', 'created_at' => now('UTC'), 'updated_at' => now('UTC')]);
    DB::table('oauth_clients')->insert(['id' => $clientId, 'name' => 'MCP client', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false]);
    DB::table('product_access_tokens')->insert([
        ['id' => 'token-subject', 'user_id' => 'Alice', 'client_id' => $clientId, 'name' => 'subject', 'scopes' => '[]', 'revoked' => false],
        ['id' => 'token-bystander', 'user_id' => 'alice', 'client_id' => $clientId, 'name' => 'bystander', 'scopes' => '[]', 'revoked' => false],
    ]);

    try {
        Passport::useTokenModel((new class extends Token
        {
            protected $table = 'product_access_tokens';
        })::class);

        $export = app(McpOAuthExporter::class)->export('Alice', (string) Str::uuid());
        $report = app(McpOAuthEraser::class)->erase('Alice', (string) Str::uuid(), McpOAuthEraser::DELETE, dryRun: true);
    } finally {
        Passport::useTokenModel($tokenModel);
        // DDL is not rolled back on a server engine: leave no unclassified table behind.
        Schema::dropIfExists('product_access_tokens');
    }

    expect(array_keys($export))->toEqualCanonicalizing(array_values(array_filter(array_keys($report->stores), static fn (string $store): bool => ! str_contains($store, ':'))))
        ->and($export)->toHaveKey('product_access_tokens')
        ->and($export)->not->toHaveKey('oauth_access_tokens')
        ->and(array_column($export['product_access_tokens']['rows'], 'name'))->toBe(['subject'])
        ->and($report->stores['product_access_tokens']['deleted'])->toBe(1);
});

it('never hands a row with another named owner to the subject through a grant id', function (): void {
    [, $subject, $bystander] = seededSubjectAndBystander();
    $bystanderGrantId = $bystander->publicIds[1];

    // A stale or misattributed grant UUID in the product's input.
    $export = app(McpOAuthExporter::class)->export($subject->userId, $subject->userPublicId, [...$subject->publicIds, $bystanderGrantId]);

    expect(array_column($export['oauth_consent_records']['rows'], 'grant_id'))->toBe([$subject->publicIds[1]])
        ->and(array_column($export['oauth_auth_code_exchanges']['rows'], 'grant_id'))->toBe([$subject->publicIds[1]]);
});

it('matches a non-ASCII user key by character, not raw bytes, on a column in another character set', function (): void {
    Schema::dropIfExists('latin1_access_tokens');
    Schema::create('latin1_access_tokens', function (Blueprint $table): void {
        $table->string('id', 100)->primary();
        $table->string('user_id', 64)->charset('latin1')->collation('latin1_bin')->nullable()->index();
        $table->uuid('client_id');
        $table->string('name')->nullable();
        $table->text('scopes')->nullable();
        $table->boolean('revoked');
        $table->dateTime('created_at')->nullable();
        $table->dateTime('updated_at')->nullable();
        $table->dateTime('expires_at')->nullable();
    });
    $tokenModel = Passport::tokenModel();
    $clientId = (string) Str::uuid();
    DB::table('oauth_client_metadata')->insert(['id' => (string) Str::uuid(), 'client_id' => $clientId, 'registration_source' => 'dcr', 'created_at' => now('UTC'), 'updated_at' => now('UTC')]);
    DB::table('oauth_clients')->insert(['id' => $clientId, 'name' => 'MCP client', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false]);
    // Stored in latin1, the bystander's 'Ã©' has the same bytes as the subject's 'é' in UTF-8.
    DB::table('latin1_access_tokens')->insert([
        ['id' => 'token-subject', 'user_id' => 'é', 'client_id' => $clientId, 'name' => 'subject', 'scopes' => '[]', 'revoked' => false],
        ['id' => 'token-bystander', 'user_id' => 'Ã©', 'client_id' => $clientId, 'name' => 'bystander', 'scopes' => '[]', 'revoked' => false],
    ]);

    try {
        Passport::useTokenModel((new class extends Token
        {
            protected $table = 'latin1_access_tokens';
        })::class);

        $export = app(McpOAuthExporter::class)->export('é', (string) Str::uuid());
        app(McpOAuthEraser::class)->erase('é', (string) Str::uuid(), McpOAuthEraser::DELETE);
        $remainingTokenIds = DB::table('latin1_access_tokens')->pluck('id')->all();
    } finally {
        Passport::useTokenModel($tokenModel);
        Schema::dropIfExists('latin1_access_tokens');
    }

    expect(array_column($export['latin1_access_tokens']['rows'], 'name'))->toBe(['subject'])
        ->and($remainingTokenIds)->toBe(['token-bystander']);
})->skip(fn (): bool => ! DB::connection() instanceof MySqlConnection, 'character sets per column are a MySQL and MariaDB feature');

it('exports and erases the person\'s credentials of a client without metadata, flagged in the export', function (): void {
    [, $subject] = seededSubjectAndBystander();
    $unregisteredClientId = (string) Str::uuid();
    DB::table('oauth_clients')->insert(['id' => $unregisteredClientId, 'name' => 'Product client', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false]);
    DB::table('oauth_access_tokens')->insert(['id' => 'unregistered-token', 'user_id' => $subject->userId, 'client_id' => $unregisteredClientId, 'name' => 'unregistered', 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
    DB::table('oauth_refresh_tokens')->insert(['id' => 'unregistered-refresh', 'access_token_id' => 'unregistered-token', 'revoked' => false, 'expires_at' => now()->addDay()]);
    DB::table('oauth_auth_codes')->insert(['id' => Str::random(80), 'user_id' => $subject->userId, 'client_id' => $unregisteredClientId, 'scopes' => '[]', 'revoked' => false, 'expires_at' => now()->addMinute()]);

    $export = app(McpOAuthExporter::class)->export($subject->userId, $subject->userPublicId, $subject->publicIds);
    $report = app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE, isDryRun: true));
    $registrationOf = static fn (array $rows): array => array_column($rows, 'client_registered');

    expect($registrationOf($export['oauth_access_tokens']['rows']))->toEqualCanonicalizing([true, false])
        ->and($registrationOf($export['oauth_refresh_tokens']['rows']))->toEqualCanonicalizing([true, false])
        ->and($registrationOf($export['oauth_auth_codes']['rows']))->toEqualCanonicalizing([true, false])
        ->and($report->stores['oauth_access_tokens']['deleted'])->toBe(2)
        ->and($report->stores['oauth_refresh_tokens']['deleted'])->toBe(2)
        ->and($report->stores['oauth_auth_codes']['deleted'])->toBe(2);
});

it('refuses export and erasure while clients serve another user provider, touching nothing', function (int $rowsPerPage): void {
    app()->instance(KeysetPages::class, new KeysetPages($rowsPerPage));
    config(['auth.providers.customers' => ['driver' => 'eloquent', 'model' => TestUser::class]]);
    $usersClientId = (string) Str::uuid();
    $customersClientId = (string) Str::uuid();
    DB::table('oauth_clients')->insert([
        ['id' => $usersClientId, 'name' => 'MCP client', 'provider' => 'users', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false],
        ['id' => $customersClientId, 'name' => 'Customer portal', 'provider' => 'customers', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false],
        ['id' => (string) Str::uuid(), 'name' => 'Customer app', 'provider' => 'customers', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false],
    ]);

    // User 7 of the users provider and customer 7 are two people.
    foreach (['user' => $usersClientId, 'customer' => $customersClientId] as $owner => $clientId) {
        DB::table('oauth_access_tokens')->insert(['id' => "{$owner}-token", 'user_id' => 7, 'client_id' => $clientId, 'name' => $owner, 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
    }

    expect(fn () => app(McpOAuthExporter::class)->export('7', (string) Str::uuid()))
        ->toThrow(AmbiguousSubjectAttributionException::class, 'MCP OAuth cannot attribute Passport credentials to one person: Passport clients serve other user providers [customers] than [users]')
        ->and(fn () => app(McpOAuthEraser::class)->erase('7', (string) Str::uuid(), McpOAuthEraser::DELETE))
        ->toThrow(AmbiguousSubjectAttributionException::class)
        ->and(DB::table('oauth_access_tokens')->count())->toBe(2);
})->with(['one page' => 1000, 'a page of one' => 1]);

it('refuses while providerless clients exist and more than one user provider is configured', function (): void {
    // Passport serves a providerless client to whichever guard authenticates:
    // a customer may hold its tokens just as well as a user.
    config(['auth.providers.customers' => ['driver' => 'eloquent', 'model' => TestUser::class]]);
    DB::table('oauth_clients')->insert(['id' => (string) Str::uuid(), 'name' => 'Personal access', 'provider' => null, 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false]);

    expect(fn () => app(McpOAuthEraser::class)->erase('7', (string) Str::uuid(), McpOAuthEraser::DELETE))
        ->toThrow(AmbiguousSubjectAttributionException::class, 'Passport clients without a provider serve whichever guard authenticates, and 2 user providers are configured');
});

it('refuses when two client providers differ only in case, which the database may fold', function (): void {
    config([
        'mcp-oauth.subject_provider' => 'users',
        'auth.providers.Users' => ['driver' => 'eloquent', 'model' => TestUser::class],
    ]);
    DB::table('oauth_clients')->insert([
        ['id' => (string) Str::uuid(), 'name' => 'Staff', 'provider' => 'users', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false],
        ['id' => (string) Str::uuid(), 'name' => 'Other', 'provider' => 'Users', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false],
    ]);

    expect(fn () => app(McpOAuthExporter::class)->export('7', (string) Str::uuid()))
        ->toThrow(AmbiguousSubjectAttributionException::class, 'other user providers [Users] than [users]');
});

it('refuses without a subject provider, and for one that is not configured', function (?string $subjectProvider, ?string $apiProvider, string $message): void {
    config(['mcp-oauth.subject_provider' => $subjectProvider, 'auth.guards.api.provider' => $apiProvider]);

    expect(fn () => app(McpOAuthExporter::class)->export('7', (string) Str::uuid()))
        ->toThrow(AmbiguousSubjectAttributionException::class, $message);
})->with([
    'none at all' => [null, null, 'No user provider names the people to export and erase'],
    'an unknown name' => ['staff', 'users', 'The subject provider [staff] is not one of auth.providers'],
    'an empty api provider' => [null, '', 'No user provider names the people to export and erase'],
]);

it('refuses when no user provider is configured at all', function (): void {
    config(['auth.providers' => null]);

    expect(fn () => app(McpOAuthExporter::class)->export('7', (string) Str::uuid()))
        ->toThrow(AmbiguousSubjectAttributionException::class, 'The subject provider [users] is not one of auth.providers');
});

it('attributes through mcp-oauth.subject_provider when the api guard names none', function (): void {
    config(['mcp-oauth.subject_provider' => 'users', 'auth.guards.api.provider' => null]);
    [, $subject] = seededSubjectAndBystander();

    $export = app(McpOAuthExporter::class)->export($subject->userId, $subject->userPublicId, $subject->publicIds);

    expect($export['oauth_access_tokens']['rows'])->toHaveCount(1);
});

it('compares user keys and token links exactly on SQLite, even on NOCASE columns', function (): void {
    $clientId = (string) Str::uuid();
    DB::table('oauth_clients')->insert(['id' => $clientId, 'name' => 'MCP client', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false]);
    DB::table('oauth_client_metadata')->insert(['id' => (string) Str::uuid(), 'client_id' => $clientId, 'registration_source' => 'dcr', 'created_at' => now('UTC'), 'updated_at' => now('UTC')]);
    DB::statement('create table nocase_access_tokens (id varchar(100) primary key, user_id varchar(64) collate nocase, client_id varchar(36), name varchar(255), scopes text, revoked integer, created_at datetime, updated_at datetime, expires_at datetime)');
    DB::statement('create table nocase_refresh_tokens (id varchar(100) primary key, access_token_id varchar(100) collate nocase, revoked integer, expires_at datetime)');
    DB::table('nocase_access_tokens')->insert([
        ['id' => 'Tok', 'user_id' => 'Alice', 'client_id' => $clientId, 'name' => 'subject', 'scopes' => '[]', 'revoked' => 0],
        ['id' => 'tok', 'user_id' => 'alice', 'client_id' => $clientId, 'name' => 'bystander', 'scopes' => '[]', 'revoked' => 0],
    ]);
    DB::table('nocase_refresh_tokens')->insert([
        ['id' => 'subject-refresh', 'access_token_id' => 'Tok', 'revoked' => 0],
        ['id' => 'bystander-refresh', 'access_token_id' => 'tok', 'revoked' => 0],
    ]);
    $models = [Passport::tokenModel(), Passport::refreshTokenModel()];

    try {
        Passport::useTokenModel((new class extends Token
        {
            protected $table = 'nocase_access_tokens';
        })::class);
        Passport::useRefreshTokenModel((new class extends RefreshToken
        {
            protected $table = 'nocase_refresh_tokens';
        })::class);

        $export = app(McpOAuthExporter::class)->export('Alice', (string) Str::uuid());
        app(McpOAuthEraser::class)->erase('Alice', (string) Str::uuid(), McpOAuthEraser::DELETE);
        $remainingTokens = DB::table('nocase_access_tokens')->pluck('id')->all();
        $remainingRefreshTokens = DB::table('nocase_refresh_tokens')->pluck('id')->all();
    } finally {
        [$tokenModel, $refreshTokenModel] = $models;
        Passport::useTokenModel($tokenModel);
        Passport::useRefreshTokenModel($refreshTokenModel);
        DB::statement('drop table nocase_access_tokens');
        DB::statement('drop table nocase_refresh_tokens');
    }

    expect(array_column($export['nocase_access_tokens']['rows'], 'name'))->toBe(['subject'])
        ->and($export['nocase_refresh_tokens']['rows'])->toHaveCount(1)
        ->and($remainingTokens)->toBe(['tok'])
        ->and($remainingRefreshTokens)->toBe(['bystander-refresh']);
})->skip(fn (): bool => DB::connection()->getDriverName() !== 'sqlite', 'NOCASE is a SQLite collation');

it('erases a token in one statement even when its client gains metadata during the erasure', function (): void {
    [, $subject] = seededSubjectAndBystander();
    $productClientId = (string) Str::uuid();
    DB::table('oauth_clients')->insert(['id' => $productClientId, 'name' => 'Product client', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false]);
    DB::table('oauth_access_tokens')->insert(['id' => 'product-token', 'user_id' => $subject->userId, 'client_id' => $productClientId, 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
    $isRegistered = false;
    // The client's metadata is restored while the erasure runs.
    DB::connection()->beforeExecuting(static function (string $sql) use (&$isRegistered, $productClientId): void {
        if (! $isRegistered && str_starts_with(strtolower($sql), 'delete') && str_contains($sql, 'oauth_access_tokens') && ! str_contains($sql, 'oauth_refresh_tokens')) {
            $isRegistered = true;
            DB::table('oauth_client_metadata')->insert(['id' => (string) Str::uuid(), 'client_id' => $productClientId, 'registration_source' => 'dcr', 'created_at' => now('UTC'), 'updated_at' => now('UTC')]);
        }
    });

    $report = app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE));

    expect($isRegistered)->toBeTrue()
        ->and($report->stores['oauth_access_tokens']['deleted'])->toBe(2)
        ->and(DB::table('oauth_access_tokens')->where('user_id', $subject->userId)->exists())->toBeFalse();
});

it('leaves refresh tokens Passport\'s purge detached from their access token to the prune', function (): void {
    [, $subject] = seededSubjectAndBystander();
    $clientId = (string) DB::table('oauth_access_tokens')->where('user_id', $subject->userId)->value('client_id');
    DB::table('oauth_access_tokens')->insert(['id' => 'expired-token', 'user_id' => $subject->userId, 'client_id' => $clientId, 'scopes' => '[]', 'revoked' => false, 'created_at' => now()->subDays(11), 'updated_at' => now()->subDays(11), 'expires_at' => now()->subDays(10)]);
    DB::table('oauth_refresh_tokens')->insert(['id' => 'detached-refresh', 'access_token_id' => 'expired-token', 'revoked' => false, 'expires_at' => now()->subHour()]);

    Artisan::call('passport:purge');

    expect(DB::table('oauth_access_tokens')->where('id', 'expired-token')->exists())->toBeFalse()
        ->and(DB::table('oauth_refresh_tokens')->where('id', 'detached-refresh')->exists())->toBeTrue();

    $dryRun = app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE, isDryRun: true));
    $report = app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE));

    // It names no one, so it is in no one's report.
    expect($report->stores)->toBe($dryRun->stores)
        ->and($report->stores)->not->toHaveKey('detached:oauth_refresh_tokens')
        ->and(DB::table('oauth_refresh_tokens')->where('id', 'detached-refresh')->exists())->toBeTrue();

    Artisan::call('mcp-oauth:prune-unused-clients');

    expect(DB::table('oauth_refresh_tokens')->where('id', 'detached-refresh')->exists())->toBeFalse();
});

it('checks attribution on the primary, not a lagging read replica', function (): void {
    config(['auth.providers.customers' => ['driver' => 'eloquent', 'model' => TestUser::class]]);
    $usersClientId = (string) Str::uuid();
    $customersClientId = (string) Str::uuid();
    DB::table('oauth_clients')->insert([
        ['id' => $usersClientId, 'name' => 'MCP client', 'provider' => 'users', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false],
        ['id' => $customersClientId, 'name' => 'Customer portal', 'provider' => 'customers', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false],
    ]);
    DB::table('oauth_access_tokens')->insert(['id' => 'customer-token', 'user_id' => 7, 'client_id' => $customersClientId, 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
    // The replica has not seen the customers client yet.
    $replica = new PDO('sqlite::memory:');
    $replica->exec('create table oauth_clients (id varchar(36), provider varchar(255))');
    $replica->exec("insert into oauth_clients (id, provider) values ('{$usersClientId}', 'users')");
    DB::connection()->setReadPdo($replica);

    expect(fn () => app(McpOAuthExporter::class)->export('7', (string) Str::uuid()))
        ->toThrow(AmbiguousSubjectAttributionException::class, 'other user providers [customers]')
        ->and(fn () => app(McpOAuthEraser::class)->erase('7', (string) Str::uuid(), McpOAuthEraser::DELETE))
        ->toThrow(AmbiguousSubjectAttributionException::class)
        ->and(DB::table('oauth_access_tokens')->useWritePdo()->where('id', 'customer-token')->exists())->toBeTrue();
});

it('never selects a client of another provider added after the attribution check', function (): void {
    $usersClientId = (string) Str::uuid();
    $customersClientId = (string) Str::uuid();
    DB::table('oauth_clients')->insert(['id' => $usersClientId, 'name' => 'MCP client', 'provider' => 'users', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false]);
    DB::table('oauth_access_tokens')->insert(['id' => 'user-token', 'user_id' => 7, 'client_id' => $usersClientId, 'name' => 'user', 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
    $isInserted = false;
    // Another session commits a customers client and customer 7's token right
    // after the check read the clients.
    DB::listen(static function (QueryExecuted $query) use (&$isInserted, $customersClientId): void {
        if (! $isInserted && str_contains($query->sql, 'oauth_clients') && str_contains($query->sql, 'provider') && str_contains($query->sql, 'is not null')) {
            $isInserted = true;
            DB::table('oauth_clients')->insert(['id' => $customersClientId, 'name' => 'Customer portal', 'provider' => 'customers', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false]);
            DB::table('oauth_access_tokens')->insert(['id' => 'customer-token', 'user_id' => 7, 'client_id' => $customersClientId, 'name' => 'customer', 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
        }
    });

    $export = app(McpOAuthExporter::class)->export('7', (string) Str::uuid());

    expect($isInserted)->toBeTrue()
        ->and(array_column($export['oauth_access_tokens']['rows'], 'name'))->toBe(['user']);

    $isInserted = false;
    DB::table('oauth_access_tokens')->where('id', 'customer-token')->delete();
    DB::table('oauth_clients')->where('id', $customersClientId)->delete();
    $report = app(McpOAuthEraser::class)->erase('7', (string) Str::uuid(), McpOAuthEraser::DELETE);

    expect($isInserted)->toBeTrue()
        ->and($report->stores['oauth_access_tokens']['deleted'])->toBe(1)
        ->and(DB::table('oauth_access_tokens')->pluck('id')->map(static fn (string $id): string => rtrim($id))->all())->toBe(['customer-token']);
});

it('compares the client provider byte for byte on PostgreSQL, even on a case-insensitive ICU column', function (): void {
    DB::statement("create collation if not exists mcp_oauth_case_insensitive (provider = icu, locale = 'und-u-ks-level2', deterministic = false)");
    DB::statement('alter table oauth_clients alter column provider type varchar(255) collate mcp_oauth_case_insensitive');
    $usersClientId = (string) Str::uuid();
    $impostorClientId = (string) Str::uuid();
    DB::table('oauth_clients')->insert(['id' => $usersClientId, 'name' => 'MCP client', 'provider' => 'users', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false]);
    DB::table('oauth_access_tokens')->insert(['id' => 'user-token', 'user_id' => 7, 'client_id' => $usersClientId, 'name' => 'user', 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
    $isInserted = false;
    // A client of a 'Users' provider, another person 7, arrives after the check.
    DB::listen(static function (QueryExecuted $query) use (&$isInserted, $impostorClientId): void {
        if (! $isInserted && str_contains($query->sql, 'oauth_clients') && str_contains($query->sql, 'provider') && str_contains($query->sql, 'is not null')) {
            $isInserted = true;
            DB::table('oauth_clients')->insert(['id' => $impostorClientId, 'name' => 'Other provider', 'provider' => 'Users', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false]);
            DB::table('oauth_access_tokens')->insert(['id' => 'impostor-token', 'user_id' => 7, 'client_id' => $impostorClientId, 'name' => 'impostor', 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
        }
    });

    $export = app(McpOAuthExporter::class)->export('7', (string) Str::uuid());

    expect($isInserted)->toBeTrue()
        ->and(array_column($export['oauth_access_tokens']['rows'], 'name'))->toBe(['user']);

    $isInserted = false;
    DB::table('oauth_access_tokens')->where('id', 'impostor-token')->delete();
    DB::table('oauth_clients')->where('id', $impostorClientId)->delete();
    $report = app(McpOAuthEraser::class)->erase('7', (string) Str::uuid(), McpOAuthEraser::DELETE);

    expect($isInserted)->toBeTrue()
        ->and($report->stores['oauth_access_tokens']['deleted'])->toBe(1)
        ->and(DB::table('oauth_access_tokens')->pluck('id')->map(static fn (string $id): string => rtrim($id))->all())->toBe(['impostor-token']);
})->skip(fn (): bool => DB::connection()->getDriverName() !== 'pgsql', 'nondeterministic ICU collations are a PostgreSQL feature');

it('exports the same UTC instant for package and Passport rows written in a non-UTC app', function (): void {
    $previousTimezone = date_default_timezone_get();
    config()->set('app.timezone', 'Asia/Tokyo');
    date_default_timezone_set('Asia/Tokyo');

    try {
        $this->travelTo(Carbon::parse('2026-11-30 09:15:42', 'UTC'));
        $fixture = exporterFixture();
        $subject = $fixture->makePerson();
        $fixture->seed($subject, null);
        $blockedHost = OAuthBlockedRedirectHost::query()->create(['host' => 'utc.example', 'created_by' => $subject->userId]);
        $passportToken = Passport::token()->newQuery()->where('user_id', $subject->userId)->sole();
        $passportToken->forceFill(['created_at' => now()])->save();

        $export = app(McpOAuthExporter::class)->export($subject->userId, $subject->userPublicId, $subject->publicIds);

        $blockedHostExport = collect($export['oauth_blocked_redirect_hosts']['rows'])->firstWhere('public_id', $blockedHost->public_id);
        expect($blockedHostExport['created_at'])->toBe('2026-11-30T09:15:42Z')
            ->and($export['oauth_access_tokens']['rows'][0]['created_at'])->toBe('2026-11-30T09:15:42Z');
    } finally {
        date_default_timezone_set($previousTimezone);
    }
});

it('exports audience and binding evidence', function (): void {
    [, $subject] = seededSubjectAndBystander();
    $export = app(McpOAuthExporter::class)->export($subject->userId, $subject->userPublicId, $subject->publicIds);

    expect($export['oauth_access_tokens']['rows'][0])->toHaveKey('audience')
        ->and($export['oauth_grant_bindings']['rows'][0])->toHaveKeys(['revocation_reason', 'metadata']);
});

it('erases refresh and access tokens before locking codes and deleting exchange evidence', function (): void {
    $driver = DB::connection()->getDriverName();

    [, $subject] = seededSubjectAndBystander();
    DB::table('oauth_grant_bindings')->where('user_identifier', $subject->userId)->update(['revoked_at' => now('UTC')]);
    $codeId = DB::table('oauth_auth_codes')->where('user_id', $subject->userId)->value('id');
    config()->set('database.connections.code_exchange_peer', DB::connection()->getConfig());
    $peer = DB::connection('code_exchange_peer');
    $credentialQueries = [];

    DB::listen(static function (QueryExecuted $query) use ($codeId, $driver, $peer, &$credentialQueries): void {
        $sql = str_replace(['`', '"'], '', strtolower($query->sql));

        if (str_starts_with($sql, 'delete from oauth_refresh_tokens')) {
            $credentialQueries[] = 'delete refresh tokens';
        }

        if (str_starts_with($sql, 'delete from oauth_access_tokens')) {
            $credentialQueries[] = 'delete access tokens';
        }

        if (str_starts_with($sql, 'delete from oauth_auth_code_exchanges')) {
            $credentialQueries[] = 'delete exchange';

            return;
        }

        if (! str_starts_with($sql, 'select * from oauth_auth_codes where id = ')) {
            return;
        }

        $credentialQueries[] = 'lock code';

        if ($driver === 'sqlite') {
            return;
        }

        expect($sql)->toEndWith('for update');
        $peer->beginTransaction();

        try {
            $peer->table('oauth_auth_codes')->where('id', $codeId)->lock('for update nowait')->first();
            test()->fail('The exchange connection acquired a code lock during erasure.');
        } catch (QueryException $exception) {
            $expectedSqlState = match (true) {
                $driver === 'pgsql' => '55P03',
                $peer instanceof MySqlConnection && $peer->isMaria() => 1205,
                default => 3572,
            };
            expect($driver === 'pgsql' ? $exception->errorInfo[0] : $exception->errorInfo[1])->toBe($expectedSqlState);
        } finally {
            $peer->rollBack();
        }
    });

    try {
        app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE));

        expect($credentialQueries)->toBe(['delete refresh tokens', 'delete access tokens', 'lock code', 'delete exchange']);
    } finally {
        DB::purge('code_exchange_peer');
    }
});

it('hides the values of the person when a deadlock inside the caller transaction is a bare PDOException', function (): void {
    $userId = (string) TestUser::query()->create()->getKey();
    $isArmed = true;
    DB::connection()->beforeExecuting(static function (string $sql) use ($userId, &$isArmed): void {
        if ($isArmed && DB::transactionLevel() === 2 && str_contains($sql, 'oauth_grant_bindings')) {
            throw new PDOException("Deadlock found: {$sql} (user_identifier = {$userId})");
        }
    });

    try {
        expect(fn () => DB::transaction(fn () => app(McpOAuthExporter::class)->export($userId, (string) Str::uuid())))
            ->toThrow(RuntimeException::class, 'MCP OAuth export could not access its data stores.');
    } finally {
        $isArmed = false;
    }
});
