<?php

declare(strict_types=1);

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Laravel\Passport\Bridge\RefreshTokenRepository as PassportRefreshTokenRepository;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Exception\OAuthServerException;
use Qiick\McpOAuth\Bridge\FamilyRevokingRefreshTokenRepository;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpRefreshTokenReusedEvent;
use Qiick\McpOAuth\Exceptions\InvalidMcpOAuthConfigException;
use Qiick\McpOAuth\Internal\ConsumedAuthCodeGrant;
use Qiick\McpOAuth\Internal\KeysetPages;
use Qiick\McpOAuth\Listeners\RecordRefreshTokenReuseListener;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Testing\FakeAuditLogger;
use Qiick\McpOAuth\Testing\FakeGrantStore;
use Qiick\McpOAuth\Tests\Support\HookedGrantStore;
use Qiick\McpOAuth\Tests\Support\PassportBootedTestCase;
use Qiick\McpOAuth\Tests\Support\TestGrantCeiling;

uses(PassportBootedTestCase::class);

beforeEach(function (): void {
    Schema::dropIfExists('oauth_refresh_tokens');
    Schema::dropIfExists('oauth_access_tokens');

    Schema::create('oauth_access_tokens', function (Blueprint $table): void {
        $table->string('id', 80)->primary();
        $table->unsignedBigInteger('user_id')->nullable()->index();
        $table->uuid('client_id');
        $table->string('name')->nullable();
        $table->text('scopes')->nullable();
        $table->boolean('revoked');
        $table->string('grant_binding_id')->nullable()->index();
        $table->timestamps();
        $table->dateTime('expires_at')->nullable();
    });

    Schema::create('oauth_refresh_tokens', function (Blueprint $table): void {
        $table->string('id', 80)->primary();
        $table->string('access_token_id', 80)->index();
        $table->boolean('revoked');
        $table->dateTime('expires_at')->nullable();
    });
});

/**
 * @return array{grant: GrantRecordData, accessTokenId: string, refreshTokenId: string, siblingAccessTokenId: string, siblingRefreshTokenId: string}
 */
function seedBoundFamily(FakeGrantStore $grantStore, string $grantId = '19cb1730-11c1-4375-aacf-dba1e44e7d59'): array
{
    $grant = new GrantRecordData(
        id: $grantId,
        clientId: '11111111-1111-1111-1111-111111111111',
        userIdentifier: '42',
        isRevoked: false,
        scopes: ['mcp:use'],
        authorizedAt: new DateTimeImmutable,
        lastUsedAt: null,
    );
    $grantStore->seed($grant);
    OAuthClientMetadata::query()->create(['client_id' => $grant->clientId, 'registration_source' => 'dcr']);

    $accessTokenId = 'access-token-primary';
    $refreshTokenId = 'refresh-token-primary';
    $siblingAccessTokenId = 'access-token-sibling';
    $siblingRefreshTokenId = 'refresh-token-sibling';

    Passport::token()->forceFill([
        'id' => $accessTokenId,
        'user_id' => 42,
        'client_id' => $grant->clientId,
        'scopes' => ['mcp:use'],
        'revoked' => false,
        'grant_binding_id' => $grantId,
        'expires_at' => now()->addHour(),
    ])->save();

    Passport::token()->forceFill([
        'id' => $siblingAccessTokenId,
        'user_id' => 42,
        'client_id' => $grant->clientId,
        'scopes' => ['mcp:use'],
        'revoked' => false,
        'grant_binding_id' => $grantId,
        'expires_at' => now()->addHour(),
    ])->save();

    Passport::refreshToken()->forceFill([
        'id' => $refreshTokenId,
        'access_token_id' => $accessTokenId,
        'revoked' => false,
        'expires_at' => now()->addDay(),
    ])->save();

    Passport::refreshToken()->forceFill([
        'id' => $siblingRefreshTokenId,
        'access_token_id' => $siblingAccessTokenId,
        'revoked' => false,
        'expires_at' => now()->addDay(),
    ])->save();

    return [
        'grant' => $grant,
        'accessTokenId' => $accessTokenId,
        'refreshTokenId' => $refreshTokenId,
        'siblingAccessTokenId' => $siblingAccessTokenId,
        'siblingRefreshTokenId' => $siblingRefreshTokenId,
    ];
}

/**
 * League-order issuance after revokeRefreshToken returns (AT then RT).
 *
 * @return array{accessTokenId: string, refreshTokenId: string}
 */
function issueTokensAfterRevoke(string $prefix, string $clientId, string $grantId): array
{
    $accessTokenId = $prefix.'-new-at';
    $refreshTokenId = $prefix.'-new-rt';

    Passport::token()->forceFill([
        'id' => $accessTokenId,
        'user_id' => 42,
        'client_id' => $clientId,
        'scopes' => ['mcp:use'],
        'revoked' => false,
        'grant_binding_id' => $grantId,
        'expires_at' => now()->addHour(),
    ])->save();

    Passport::refreshToken()->forceFill([
        'id' => $refreshTokenId,
        'access_token_id' => $accessTokenId,
        'revoked' => false,
        'expires_at' => now()->addDay(),
    ])->save();

    return compact('accessTokenId', 'refreshTokenId');
}

it('binds Passport RefreshTokenRepository to the family-revoking implementation while OAuth is on', function (): void {
    // Off, Passport keeps its own repository (see PassportAuthCodeTtlTest, S2).
    $this->wireProduct();

    expect(app(PassportRefreshTokenRepository::class))
        ->toBeInstanceOf(FamilyRevokingRefreshTokenRepository::class);
});

it('marks a live refresh token revoked without touching the family on first revoke', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    $repository->revokeRefreshToken($family['refreshTokenId']);

    expect(Passport::refreshToken()->newQuery()->whereKey($family['refreshTokenId'])->value('revoked'))->toBeTrue()
        ->and(Passport::refreshToken()->newQuery()->whereKey($family['siblingRefreshTokenId'])->value('revoked'))->toBeFalse()
        ->and(Passport::token()->newQuery()->whereKey($family['accessTokenId'])->value('revoked'))->toBeFalse()
        ->and($grantStore->find($family['grant']->id)?->isRevoked)->toBeFalse()
        ->and($grantStore->revocations)->toBe([]);
});

it('revokes the token family and throws invalid_grant when a used refresh token is presented again', function (int $rowsPerPage): void {
    app()->instance(KeysetPages::class, new KeysetPages($rowsPerPage));
    Event::fake([McpRefreshTokenReusedEvent::class]);

    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    $repository->revokeRefreshToken($family['refreshTokenId']);

    expect(fn () => $repository->revokeRefreshToken($family['refreshTokenId']))
        ->toThrow(OAuthServerException::class);

    expect(Passport::token()->newQuery()->whereKey($family['accessTokenId'])->value('revoked'))->toBeTrue()
        ->and(Passport::token()->newQuery()->whereKey($family['siblingAccessTokenId'])->value('revoked'))->toBeTrue()
        ->and(Passport::refreshToken()->newQuery()->whereKey($family['refreshTokenId'])->value('revoked'))->toBeTrue()
        ->and(Passport::refreshToken()->newQuery()->whereKey($family['siblingRefreshTokenId'])->value('revoked'))->toBeTrue()
        ->and($grantStore->find($family['grant']->id)?->isRevoked)->toBeTrue()
        ->and($grantStore->revocations)->toHaveCount(1)
        ->and($grantStore->revocations[0]['reason'])->toBe(RevocationReasonEnum::Reuse);

    Event::assertDispatched(McpRefreshTokenReusedEvent::class, function (McpRefreshTokenReusedEvent $event) use ($family): bool {
        // 2 access + 1 still-live sibling refresh (primary RT already CAS-revoked).
        return $event->grantId === $family['grant']->id
            && $event->clientId === $family['grant']->clientId
            && $event->userIdentifier === hash_hmac('sha256', 'mcp-oauth:access-token-subject:'.('42'), (string) config('app.key'))
            && $event->revokedTokenCount === 3;
    });
})->with(['one page' => KeysetPages::ROWS_PER_PAGE, 'a page of one' => 1]);

it('audits detected refresh reuse through an opted-in product activity sink', function (): void {
    $auditLog = new FakeAuditLogger;
    app()->instance(AuditLoggerContract::class, $auditLog);
    Event::listen(McpRefreshTokenReusedEvent::class, RecordRefreshTokenReuseListener::class);
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    $repository->revokeRefreshToken($family['refreshTokenId']);
    expect($auditLog->entries)->toBe([]);
    expect(fn () => $repository->revokeRefreshToken($family['refreshTokenId']))->toThrow(OAuthServerException::class);

    expect($auditLog->entries)->toBe([[
        'event' => 'oauth_refresh_token_reused', 'causer' => null, 'grantId' => $family['grant']->id,
        'properties' => ['client_id' => $family['grant']->clientId, 'revoked_token_count' => 3],
    ]]);

    $installId = (string) Str::uuid7();
    event(new McpRefreshTokenReusedEvent($family['grant']->clientId, 'pseudonym', $family['grant']->id, 2, $installId));
    expect($auditLog->entries[1]['properties'])->toBe([
        'client_id' => $family['grant']->clientId, 'revoked_token_count' => 2, 'install_id' => $installId,
    ]);
});

it('treats a missing refresh token as revoked without family side effects', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    expect($repository->isRefreshTokenRevoked('missing-refresh-token'))->toBeTrue()
        ->and(Passport::token()->newQuery()->whereKey($family['accessTokenId'])->value('revoked'))->toBeFalse()
        ->and($grantStore->revocations)->toBe([]);
});

it('allows a first revoke when the access token has no grant binding', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    Passport::token()->newQuery()->whereKey($family['accessTokenId'])->update(['grant_binding_id' => null]);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    $repository->revokeRefreshToken($family['refreshTokenId']);

    expect(Passport::refreshToken()->newQuery()->whereKey($family['refreshTokenId'])->value('revoked'))->toBeTrue()
        ->and($grantStore->find($family['grant']->id)?->isRevoked)->toBeFalse();
});

it('refuses the first revoke when the bound grant is gone', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    Passport::token()->newQuery()->whereKey($family['accessTokenId'])->update(['grant_binding_id' => (string) Str::uuid7()]);

    expect(fn () => app(FamilyRevokingRefreshTokenRepository::class)->revokeRefreshToken($family['refreshTokenId']))
        ->toThrow(OAuthServerException::class);
});

it('hands the verified grant to the token that a first revoke makes room for', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);

    app(FamilyRevokingRefreshTokenRepository::class)->revokeRefreshToken($family['refreshTokenId']);

    expect(app(ConsumedAuthCodeGrant::class)->take())->toBe($family['grant']->id);
});

it('refuses a live refresh token whose binding is retired, without calling it reuse', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);
    expect($repository->isRefreshTokenRevoked($family['refreshTokenId']))->toBeFalse();

    GrantBindingsService::retire(GrantBindingsService::query()->where('grant_id', $family['grant']->id));

    expect($repository->isRefreshTokenRevoked($family['refreshTokenId']))->toBeTrue()
        ->and($grantStore->revocations)->toBe([]);
});

it('revokes the family at once on reuse after a rotation was refused on the same instance', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);
    $repository->revokeRefreshToken($family['refreshTokenId']);

    // A long-lived worker keeps the repository between requests.
    expect(fn () => $repository->rotate(static fn () => throw OAuthServerException::invalidScope('mcp:use')))->toThrow(OAuthServerException::class)
        ->and($grantStore->revocations)->toBe([])
        ->and(fn () => $repository->revokeRefreshToken($family['refreshTokenId']))->toThrow(OAuthServerException::class)
        ->and($grantStore->revocations)->toHaveCount(1);
});

it('S59: refuses refresh when the bound access token row is missing', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    Passport::token()->newQuery()->whereKey($family['accessTokenId'])->delete();
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    expect($repository->isRefreshTokenRevoked($family['refreshTokenId']))->toBeTrue();
});

it('revokes refresh tokens pointing at a purged access token without touching the grant', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    Passport::token()->newQuery()->whereKey($family['accessTokenId'])->delete();
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    $repository->revokeFamilyForRefreshToken($family['refreshTokenId']);

    expect(Passport::refreshToken()->newQuery()->whereKey($family['refreshTokenId'])->value('revoked'))->toBeTrue()
        ->and(Passport::token()->newQuery()->whereKey($family['siblingAccessTokenId'])->value('revoked'))->toBeFalse()
        ->and($grantStore->find($family['grant']->id)?->isRevoked)->toBeFalse();
});

it('is a no-op when revokeFamily is called for an unknown refresh token', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    $repository->revokeFamilyForRefreshToken('no-such-refresh');

    expect($grantStore->revocations)->toBe([]);
});

it('returns false from isRefreshTokenRevoked for a live bound refresh token', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    expect($repository->isRefreshTokenRevoked($family['refreshTokenId']))->toBeFalse();
});

it('S59: refuses refresh when the access token is revoked but the grant is still active', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    Passport::token()->newQuery()->whereKey($family['accessTokenId'])->update(['revoked' => true]);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    expect($repository->isRefreshTokenRevoked($family['refreshTokenId']))->toBeTrue()
        ->and($grantStore->find($family['grant']->id)?->isRevoked)->toBeTrue();
});

it('throws opaque invalid_grant with League wording on CAS miss', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    $repository->revokeRefreshToken($family['refreshTokenId']);

    try {
        $repository->revokeRefreshToken($family['refreshTokenId']);
        expect(false)->toBeTrue('expected OAuthServerException');
    } catch (OAuthServerException $exception) {
        expect($exception->getErrorType())->toBe('invalid_grant')
            ->and($exception->getHint())->toBe('Token has been revoked');
    }
});

it('throws the same opaque invalid_grant hint when CAS wins but the grant was already revoked', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    Passport::token()->newQuery()->whereKey($family['accessTokenId'])->update(['revoked' => true]);
    $grantStore->revoke($family['grant']->id, null, RevocationReasonEnum::Reuse);

    try {
        $repository->revokeRefreshToken($family['refreshTokenId']);
        expect(false)->toBeTrue('expected OAuthServerException');
    } catch (OAuthServerException $exception) {
        expect($exception->getErrorType())->toBe('invalid_grant')
            ->and($exception->getHint())->toBe('Token has been revoked')
            ->and(Passport::refreshToken()->newQuery()->whereKey($family['refreshTokenId'])->value('revoked'))->toBeTrue();
    }
});

it('revokes the family when isRefreshTokenRevoked sees an already-revoked refresh token', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    Passport::refreshToken()->newQuery()->whereKey($family['refreshTokenId'])->update(['revoked' => true]);

    expect($repository->isRefreshTokenRevoked($family['refreshTokenId']))->toBeTrue()
        ->and(Passport::token()->newQuery()->whereKey($family['siblingAccessTokenId'])->value('revoked'))->toBeTrue()
        ->and($grantStore->find($family['grant']->id)?->isRevoked)->toBeTrue();
});

it('S59: refuses a refresh token whose access token has no active bound grant', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    $grantStore->revoke($family['grant']->id, null, RevocationReasonEnum::User);

    expect($repository->isRefreshTokenRevoked($family['refreshTokenId']))->toBeTrue()
        ->and(Passport::token()->newQuery()->whereKey($family['accessTokenId'])->value('revoked'))->toBeTrue()
        ->and(Passport::refreshToken()->newQuery()->whereKey($family['siblingRefreshTokenId'])->value('revoked'))->toBeTrue();
});

it('does not revoke a newer grant when reuse hits a family bound to an older grant', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $oldFamily = seedBoundFamily($grantStore, '0d515190-073c-4c94-b3d2-be8b2fd71408');
    $newGrant = new GrantRecordData(
        id: '6e725ed5-97b8-4faf-9cbf-75afd468b691',
        clientId: $oldFamily['grant']->clientId,
        userIdentifier: '42',
        isRevoked: false,
        scopes: ['mcp:use'],
        authorizedAt: new DateTimeImmutable,
        lastUsedAt: null,
    );
    $grantStore->seed($newGrant);

    Passport::token()->forceFill([
        'id' => 'access-token-new',
        'user_id' => 42,
        'client_id' => $newGrant->clientId,
        'scopes' => ['mcp:use'],
        'revoked' => false,
        'grant_binding_id' => $newGrant->id,
        'expires_at' => now()->addHour(),
    ])->save();

    $repository = app(FamilyRevokingRefreshTokenRepository::class);
    $repository->revokeRefreshToken($oldFamily['refreshTokenId']);

    expect(fn () => $repository->revokeRefreshToken($oldFamily['refreshTokenId']))
        ->toThrow(OAuthServerException::class);

    expect($grantStore->find($oldFamily['grant']->id)?->isRevoked)->toBeTrue()
        ->and($grantStore->find($newGrant->id)?->isRevoked)->toBeFalse()
        ->and(Passport::token()->newQuery()->whereKey('access-token-new')->value('revoked'))->toBeFalse();
});

it('stops the League-order race loser before any new tokens are issued', function (): void {
    if (! function_exists('pcntl_fork') || ! function_exists('pcntl_waitpid')) {
        expect(function_exists('pcntl_fork'))->toBeTrue('pcntl is required for the parallel race test');

        return;
    }

    $defaultConnection = (string) config('database.default');
    $sqliteRacePath = null;

    // CI Databases (mysql|pgsql) use the default connection. SQLite :memory: is
    // not shareable across forks, so fall back to a WAL file for that engine.
    if ($defaultConnection === 'sqlite') {
        $sqliteRacePath = tempnam(sys_get_temp_dir(), 'mcp-oauth-race-');
        expect($sqliteRacePath)->not->toBeFalse();
        config([
            'passport.connection' => 'sqlite_race',
            'database.connections.sqlite_race' => [
                'driver' => 'sqlite',
                'database' => $sqliteRacePath,
                'prefix' => '',
                'foreign_key_constraints' => true,
            ],
        ]);
        DB::purge('sqlite_race');
        DB::reconnect('sqlite_race');
        DB::connection('sqlite_race')->statement('PRAGMA journal_mode=WAL;');
        DB::connection('sqlite_race')->statement('PRAGMA busy_timeout=5000;');

        Schema::connection('sqlite_race')->dropIfExists('oauth_refresh_tokens');
        Schema::connection('sqlite_race')->dropIfExists('oauth_access_tokens');
        Schema::connection('sqlite_race')->create('oauth_access_tokens', function (Blueprint $table): void {
            $table->string('id', 80)->primary();
            $table->unsignedBigInteger('user_id')->nullable()->index();
            $table->uuid('client_id');
            $table->string('name')->nullable();
            $table->text('scopes')->nullable();
            $table->boolean('revoked');
            $table->string('grant_binding_id')->nullable()->index();
            $table->timestamps();
            $table->dateTime('expires_at')->nullable();
        });
        Schema::connection('sqlite_race')->create('oauth_refresh_tokens', function (Blueprint $table): void {
            $table->string('id', 80)->primary();
            $table->string('access_token_id', 80)->index();
            $table->boolean('revoked');
            $table->dateTime('expires_at')->nullable();
        });
        TestGrantCeiling::createSchema();

        foreach (['2026_11_22_100000_create_oauth_client_metadata_table.php', '2026_12_02_100000_create_oauth_grant_bindings_table.php'] as $migrationFile) {
            $migration = require __DIR__.'/../../database/migrations/'.$migrationFile;
            (fn (object $migrationToRun) => $this->runMigration($migrationToRun, 'up'))->call(app('migrator'), $migration);
        }
    }

    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $refreshTokenId = $family['refreshTokenId'];
    $clientId = $family['grant']->clientId;
    $grantId = $family['grant']->id;

    $barrierPath = tempnam(sys_get_temp_dir(), 'mcp-oauth-barrier-');
    $resultDir = sys_get_temp_dir().'/mcp-oauth-race-'.bin2hex(random_bytes(4));
    mkdir($resultDir);
    expect($barrierPath)->not->toBeFalse();
    file_put_contents($barrierPath, '0');

    // Drop the parent's handle so forked children are not sharing a locked PDO.
    if ($sqliteRacePath !== null) {
        DB::connection('sqlite_race')->statement('PRAGMA busy_timeout=30000;');
        DB::disconnect('sqlite_race');
    } else {
        DB::disconnect($defaultConnection);
    }

    $childPids = [];

    for ($childIndex = 0; $childIndex < 2; $childIndex++) {
        $childPid = pcntl_fork();

        if ($childPid === -1) {
            throw new RuntimeException('pcntl_fork failed');
        }

        if ($childPid === 0) {
            $barrierHandle = fopen($barrierPath, 'c+');
            flock($barrierHandle, LOCK_EX);
            $readyCount = (int) stream_get_contents($barrierHandle);
            $readyCount++;
            ftruncate($barrierHandle, 0);
            rewind($barrierHandle);
            fwrite($barrierHandle, (string) $readyCount);
            flock($barrierHandle, LOCK_UN);

            while (true) {
                flock($barrierHandle, LOCK_SH);
                rewind($barrierHandle);
                $readyCount = (int) stream_get_contents($barrierHandle);
                flock($barrierHandle, LOCK_UN);

                if ($readyCount >= 2) {
                    break;
                }

                usleep(1_000);
            }

            fclose($barrierHandle);

            if ($sqliteRacePath !== null) {
                DB::purge('sqlite_race');
                DB::reconnect('sqlite_race');
                DB::connection('sqlite_race')->statement('PRAGMA busy_timeout=30000;');
            } else {
                DB::purge($defaultConnection);
                DB::reconnect($defaultConnection);
            }

            $prefix = 'fork-child'.$childIndex;
            $outcome = 'lost';

            try {
                // League: AT revoke then RT revoke; then issue only if revoke returns.
                Passport::token()->newQuery()->whereKey($family['accessTokenId'])->update(['revoked' => true]);
                app(FamilyRevokingRefreshTokenRepository::class)->revokeRefreshToken($refreshTokenId);
                issueTokensAfterRevoke($prefix, $clientId, $grantId);
                $outcome = 'won';
            } catch (Throwable) {
                // OAuth invalid_grant, or engine lock contention: never issue.
                $outcome = 'lost';
            }

            file_put_contents($resultDir.'/'.$prefix.'.txt', $outcome);
            posix_kill(getmypid(), SIGKILL);
            exit(0);
        }

        $childPids[] = $childPid;
    }

    foreach ($childPids as $childPid) {
        pcntl_waitpid($childPid, $status);
    }

    if ($sqliteRacePath !== null) {
        DB::purge('sqlite_race');
        DB::reconnect('sqlite_race');
    } else {
        DB::purge($defaultConnection);
        DB::reconnect($defaultConnection);
    }

    $outcomes = [];

    foreach (['fork-child0', 'fork-child1'] as $prefix) {
        $outcomes[$prefix] = trim((string) file_get_contents($resultDir.'/'.$prefix.'.txt'));
    }

    $winners = array_keys(array_filter($outcomes, static fn (string $outcome): bool => $outcome === 'won'));
    $losers = array_keys(array_filter($outcomes, static fn (string $outcome): bool => $outcome === 'lost'));

    expect($losers)->not->toBeEmpty('at least one race participant must lose the CAS')
        ->and(count($winners))->toBeLessThanOrEqual(1);

    foreach ($losers as $loserPrefix) {
        expect(Passport::token()->newQuery()->whereKey($loserPrefix.'-new-at')->exists())->toBeFalse(
            'race loser must not persist an access token',
        )->and(Passport::refreshToken()->newQuery()->whereKey($loserPrefix.'-new-rt')->exists())->toBeFalse(
            'race loser must not persist a refresh token',
        );
    }

    config(['passport.connection' => null]);
    @unlink($barrierPath);

    foreach (glob($resultDir.'/*') ?: [] as $resultFile) {
        @unlink($resultFile);
    }
    @rmdir($resultDir);

    if ($sqliteRacePath !== null) {
        @unlink($sqliteRacePath);
        @unlink($sqliteRacePath.'-wal');
        @unlink($sqliteRacePath.'-shm');
    }
});

it('logs a CAS miss without putting it in the client hint', function (): void {
    Log::spy();

    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);
    $repository->revokeRefreshToken($family['refreshTokenId']);

    expect(fn () => $repository->revokeRefreshToken($family['refreshTokenId']))->toThrow(OAuthServerException::class);

    Log::shouldHaveReceived('warning')->once()->with('MCP OAuth refresh refused: reuse or race (CAS miss).');
});

it('logs a refresh refused because the bound grant was revoked meanwhile', function (): void {
    Log::spy();

    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $grantStore->revoke($family['grant']->id, null, RevocationReasonEnum::User);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    expect(fn () => $repository->revokeRefreshToken($family['refreshTokenId']))->toThrow(OAuthServerException::class);

    Log::shouldHaveReceived('warning')->once()->with('MCP OAuth refresh refused: bound grant already revoked.');
});

it('S59: refuses refresh for an unbound access token and revokes only the unbound family', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    Passport::token()->newQuery()->whereKey($family['accessTokenId'])->update(['grant_binding_id' => null]);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    expect($repository->isRefreshTokenRevoked($family['refreshTokenId']))->toBeTrue()
        ->and(Passport::token()->newQuery()->whereKey($family['accessTokenId'])->value('revoked'))->toBeTrue()
        ->and(Passport::refreshToken()->newQuery()->whereKey($family['refreshTokenId'])->value('revoked'))->toBeTrue()
        // Same client and user, but bound to a grant: another family.
        ->and(Passport::token()->newQuery()->whereKey($family['siblingAccessTokenId'])->value('revoked'))->toBeFalse()
        ->and($grantStore->revocations)->toBe([]);
});

it('treats an empty binding as no binding', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    Passport::token()->newQuery()->whereKey($family['accessTokenId'])->update(['grant_binding_id' => '']);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    $repository->revokeRefreshToken($family['refreshTokenId']);

    expect(Passport::refreshToken()->newQuery()->whereKey($family['refreshTokenId'])->value('revoked'))->toBeTrue()
        ->and($grantStore->revocations)->toBe([]);
});

it('resolves an integer binding to the grant it names', function (): void {
    Event::fake([McpRefreshTokenReusedEvent::class]);
    Schema::table('oauth_access_tokens', function (Blueprint $table): void {
        $table->unsignedBigInteger('grant_number')->nullable();
    });
    config(['mcp-oauth.grant_binding_column' => 'grant_number']);

    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $aliasedGrantStore = new HookedGrantStore($grantStore);
    $aliasedGrantStore->grantIdsByBindingKey[7] = $family['grant']->id;
    app()->instance(GrantStoreContract::class, $aliasedGrantStore);
    GrantBindingsService::query()->where('grant_id', $family['grant']->id)->update(['passport_binding_key' => '7']);
    Passport::token()->newQuery()->update(['grant_number' => 7, 'grant_binding_id' => null]);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    expect($repository->isRefreshTokenRevoked($family['refreshTokenId']))->toBeFalse();

    $repository->revokeRefreshToken($family['refreshTokenId']);

    expect(fn () => $repository->revokeRefreshToken($family['refreshTokenId']))->toThrow(OAuthServerException::class);

    expect($grantStore->revocations)->toHaveCount(1)
        ->and($grantStore->revocations[0]['grantId'])->toBe($family['grant']->id)
        ->and(Passport::token()->newQuery()->whereKey($family['siblingAccessTokenId'])->value('revoked'))->toBeTrue();

    Event::assertDispatched(McpRefreshTokenReusedEvent::class, fn (McpRefreshTokenReusedEvent $event): bool => $event->grantId === $family['grant']->id);
});

it('fails closed when the binding column is not configured', function (mixed $configuredColumn): void {
    config(['mcp-oauth.grant_binding_column' => $configuredColumn]);

    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    expect(fn () => $repository->isRefreshTokenRevoked($family['refreshTokenId']))
        ->toThrow(InvalidMcpOAuthConfigException::class, 'grant_binding_column');
})->with([
    'null' => [null],
    'empty string' => [''],
]);

it('rotates a refresh token whose access token row was purged', function (): void {
    /** @var FakeGrantStore $grantStore */
    $grantStore = app(GrantStoreContract::class);
    $family = seedBoundFamily($grantStore);
    Passport::token()->newQuery()->whereKey($family['accessTokenId'])->delete();
    $repository = app(FamilyRevokingRefreshTokenRepository::class);

    $repository->revokeRefreshToken($family['refreshTokenId']);

    expect(Passport::refreshToken()->newQuery()->whereKey($family['refreshTokenId'])->value('revoked'))->toBeTrue()
        ->and($grantStore->revocations)->toBe([]);
});

it('leaves other refresh tokens alone when a custom schema allows a null access_token_id', function (): void {
    Schema::dropIfExists('oauth_refresh_tokens');
    Schema::create('oauth_refresh_tokens', function (Blueprint $table): void {
        $table->string('id', 80)->primary();
        $table->string('access_token_id', 80)->nullable()->index();
        $table->boolean('revoked');
        $table->dateTime('expires_at')->nullable();
    });

    foreach (['orphan-refresh-of-one-user', 'orphan-refresh-of-another-user'] as $orphanRefreshTokenId) {
        Passport::refreshToken()->forceFill([
            'id' => $orphanRefreshTokenId,
            'access_token_id' => null,
            'revoked' => false,
            'expires_at' => now()->addDay(),
        ])->save();
    }

    app(FamilyRevokingRefreshTokenRepository::class)->revokeFamilyForRefreshToken('orphan-refresh-of-one-user');

    expect(Passport::refreshToken()->newQuery()->whereKey('orphan-refresh-of-another-user')->value('revoked'))->toBeFalse();
});
