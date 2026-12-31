<?php

declare(strict_types=1);

use Illuminate\Config\Repository;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Laravel\Passport\AuthCode;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Laravel\Passport\RefreshToken;
use Laravel\Passport\Token;
use Qiick\McpOAuth\Contracts\AdminSwitchContract;
use Qiick\McpOAuth\Contracts\BatchGrantLookupContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Events\McpRevokedRecordsPurgedEvent;
use Qiick\McpOAuth\Events\McpUnusedClientsPrunedEvent;
use Qiick\McpOAuth\Export\McpOAuthExporter;
use Qiick\McpOAuth\McpOAuthReadiness;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\PendingRevocationsService;
use Qiick\McpOAuth\Testing\FakeAdminSwitch;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\ExtendedGrantStore;
use Qiick\McpOAuth\Tests\Support\HookedGrantStore;
use Qiick\McpOAuth\Tests\Support\TestGrantCeiling;
use Qiick\McpOAuth\Tests\Support\TestUser;

uses(AuthorizeFlowTestCase::class);

/**
 * Retention for revoked clients,
 * revoked grants and consent evidence go 90 days after revocation, never
 * earlier; never-authorised DCR clients go after 24 hours; `mcp-oauth:check`
 * reports readiness.
 */
beforeEach(function (): void {
    $this->travelTo(now()->startOfMinute());
});

/**
 * A DCR client revoked the given number of days ago, with one token and code.
 */
function clientRevokedDaysAgo(AuthorizeFlowTestCase $testCase, int $days): Client
{
    $client = $testCase->createClient(isRevoked: true);
    OAuthClientMetadata::query()->where('client_id', $client->getKey())->update(['revoked_at' => now('UTC')->subDays($days)]);
    DB::table('oauth_access_tokens')->insert([
        'id' => 'token-'.$client->getKey(), 'user_id' => 1, 'client_id' => $client->getKey(), 'name' => null,
        'scopes' => '[]', 'revoked' => true, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addDay(),
    ]);
    DB::table('oauth_refresh_tokens')->insert([
        'id' => 'refresh-'.$client->getKey(), 'access_token_id' => 'token-'.$client->getKey(), 'revoked' => true, 'expires_at' => now()->addDay(),
    ]);
    DB::table('oauth_auth_codes')->insert([
        'id' => 'code-'.$client->getKey(), 'user_id' => 1, 'client_id' => $client->getKey(),
        'scopes' => '[]', 'revoked' => true, 'expires_at' => now()->addMinutes(10),
    ]);

    return $client;
}

function grantRevokedDaysAgo(AuthorizeFlowTestCase $testCase, int $days): GrantRecordData
{
    $grant = new GrantRecordData(
        id: (string) Str::uuid7(),
        clientId: (string) Str::uuid7(),
        userIdentifier: '1',
        isRevoked: false,
        scopes: ['mcp:read'],
        authorizedAt: null,
        lastUsedAt: null,
    );
    $testCase->grantStore()->seed($grant);
    $currentTime = now('UTC');
    $testCase->travelTo($currentTime->copy()->subDays($days));
    $testCase->grantStore()->revoke($grant->id, null, RevocationReasonEnum::User);
    $testCase->travelTo($currentTime);

    return $grant;
}

function consentRecord(array $attributes): OAuthConsentRecord
{
    return OAuthConsentRecord::query()->create([
        'client_id' => (string) Str::uuid7(),
        'user_identifier' => '1',
        'decision' => 'approved',
        'redirect_uri' => 'https://app.example/callback',
        'redirect_host' => 'app.example',
        'requested_scopes' => ['mcp:use'],
        ...$attributes,
    ]);
}

// --- mcp-oauth:prune-revoked ----------------------------------------------------

it('purges expired consent records and revoked clients in chunks of 100 (F9)', function (): void {
    foreach (range(1, 120) as $recordNumber) {
        consentRecord(['decision' => 'denied', 'retention_until' => now('UTC')->subDay()]);
    }

    foreach (range(1, 101) as $clientNumber) {
        clientRevokedDaysAgo($this, 91);
    }

    $statements = [];
    DB::listen(static function (QueryExecuted $query) use (&$statements): void {
        $statements[] = $query->sql;
    });

    $this->artisan('mcp-oauth:prune-revoked')->assertSuccessful();

    $consentRecordDeletes = array_filter($statements, static fn (string $sql): bool => preg_match('/^delete from .?oauth_consent_records/', $sql) === 1);
    $clientMetadataPages = array_filter($statements, static fn (string $sql): bool => preg_match('/^select .* from .?oauth_client_metadata.? where .*revoked_at.* limit 100$/', $sql) === 1);
    $consentRecordPages = array_filter($statements, static fn (string $sql): bool => preg_match('/^select .* from .?oauth_consent_records.? where .*retention_until.* limit 100$/', $sql) === 1);

    expect(OAuthConsentRecord::query()->count())->toBe(0)
        ->and(OAuthClientMetadata::query()->count())->toBe(0)
        ->and($consentRecordDeletes)->toHaveCount(2)
        ->and(count($consentRecordPages))->toBeGreaterThanOrEqual(2)
        ->and(count($clientMetadataPages))->toBeGreaterThanOrEqual(2);
});

it('keeps a consent record whose retention was extended after the purge selected it', function (): void {
    $extendedRecord = consentRecord(['decision' => 'denied', 'retention_until' => now('UTC')->subDay()]);
    consentRecord(['decision' => 'denied', 'retention_until' => now('UTC')->subDay()]);
    $hasExtended = false;
    // Between the page read and its delete, another process extends one deadline.
    DB::listen(static function (QueryExecuted $query) use ($extendedRecord, &$hasExtended): void {
        if (! $hasExtended && preg_match('/^select .* from .?oauth_consent_records.? where .*retention_until.* limit 100$/', $query->sql) === 1) {
            $hasExtended = true;
            DB::table('oauth_consent_records')->where('id', $extendedRecord->getKey())->update(['retention_until' => now('UTC')->addDays(30)]);
        }
    });

    $this->artisan('mcp-oauth:prune-revoked')
        ->expectsOutputToContain('1 consent record')
        ->assertSuccessful();

    expect(OAuthConsentRecord::query()->pluck('id')->all())->toBe([$extendedRecord->getKey()]);
});

it('reports the clients it deleted, not a count taken before', function (): void {
    // A full first page, so the purge reads a second one.
    foreach (range(1, 100) as $clientNumber) {
        clientRevokedDaysAgo($this, 91);
    }

    $hasInserted = false;
    // Another client revoked long ago lands after the first page: the second page deletes it too.
    DB::listen(function (QueryExecuted $query) use (&$hasInserted): void {
        if (! $hasInserted && preg_match('/^select .* from .?oauth_client_metadata.? where .*revoked_at.* limit 100$/', $query->sql) === 1) {
            $hasInserted = true;
            clientRevokedDaysAgo($this, 95);
        }
    });

    Artisan::call('mcp-oauth:prune-revoked');

    expect(OAuthClientMetadata::query()->count())->toBe(0)
        ->and(Artisan::output())->toContain('Purged 101 clients');
});

it('purges a revoked client only once 90 full days have passed', function (int $days, bool $isPurged): void {
    $this->enableOAuth();
    $client = clientRevokedDaysAgo($this, $days);
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), (string) $this->createUser()->getKey(), false, [], null, null);
    $this->grantStore()->seed($grant);

    $this->artisan('mcp-oauth:prune-revoked')->assertSuccessful();

    expect(Client::query()->whereKey($client->getKey())->exists())->toBe(! $isPurged)
        ->and(GrantBindingsService::query()->where('grant_id', $grant->id)->exists())->toBe(! $isPurged)
        ->and(OAuthClientMetadata::query()->where('client_id', $client->getKey())->exists())->toBe(! $isPurged)
        ->and(DB::table('oauth_access_tokens')->where('client_id', $client->getKey())->exists())->toBe(! $isPurged)
        ->and(DB::table('oauth_refresh_tokens')->where('id', 'refresh-'.$client->getKey())->exists())->toBe(! $isPurged)
        ->and(DB::table('oauth_auth_codes')->where('client_id', $client->getKey())->exists())->toBe(! $isPurged);
})->with([
    '89 days' => [89, false],
    '90 days' => [90, false],
    '91 days' => [91, true],
]);

it('asks the product to purge its grants revoked more than 90 days ago', function (int $days, bool $isPurged): void {
    $this->enableOAuth();
    $grant = grantRevokedDaysAgo($this, $days);
    GrantBindingsService::query()->where('grant_id', $grant->id)->update(['revoked_at' => now('UTC')->subDays($days)]);

    $this->artisan('mcp-oauth:prune-revoked')
        ->expectsOutput('Purged '.(int) $isPurged.' grant bindings.')
        ->assertSuccessful();

    expect($this->grantStore()->find($grant->id) === null)->toBe($isPurged)
        ->and(GrantBindingsService::query()->where('grant_id', $grant->id)->exists())->toBe(! $isPurged);
})->with([
    '89 days' => [89, false],
    '90 days' => [90, false],
    '91 days' => [91, true],
]);

it('purges consent evidence past its retention and starts the clock for a grant no longer active', function (): void {
    $this->enableOAuth();
    $revokedGrant = grantRevokedDaysAgo($this, 3);
    $oldRevokedGrant = grantRevokedDaysAgo($this, 91);
    $this->grantStore()->seed($liveGrant = new GrantRecordData(
        id: (string) Str::uuid7(), clientId: (string) Str::uuid7(), userIdentifier: '1',
        isRevoked: false, scopes: ['mcp:read'], authorizedAt: null, lastUsedAt: null,
    ));
    $expiredDenial = consentRecord(['decision' => 'denied', 'retention_until' => now('UTC')->subDay()]);
    $keptDenial = consentRecord(['decision' => 'denied', 'retention_until' => now('UTC')->addDay()]);
    $liveApproval = consentRecord(['grant_id' => $liveGrant->id]);
    $revokedApproval = consentRecord(['grant_id' => $revokedGrant->id]);
    $expiredApproval = consentRecord(['grant_id' => $oldRevokedGrant->id]);
    $orphanApproval = consentRecord(['grant_id' => (string) Str::uuid7()]);

    $this->artisan('mcp-oauth:prune-revoked')->assertSuccessful();

    expect(OAuthConsentRecord::query()->whereKey($expiredDenial->getKey())->exists())->toBeFalse()
        ->and(OAuthConsentRecord::query()->whereKey($keptDenial->getKey())->exists())->toBeTrue()
        ->and($expiredApproval->fresh())->toBeNull()
        ->and(OAuthConsentRecord::query()->find($liveApproval->getKey())?->retention_until)->toBeNull()
        ->and(OAuthConsentRecord::query()->find($revokedApproval->getKey())?->retention_until?->toIso8601String())->toBe(now('UTC')->addDays(87)->toIso8601String())
        ->and(OAuthConsentRecord::query()->find($orphanApproval->getKey())?->retention_until?->toIso8601String())->toBe(now('UTC')->addDays(90)->toIso8601String());
});

it('never purges a Passport client the package did not register', function (): void {
    $this->enableOAuth();
    $productClient = clientRevokedDaysAgo($this, 200);
    OAuthClientMetadata::query()->where('client_id', $productClient->getKey())->delete();

    $this->artisan('mcp-oauth:prune-revoked')->assertSuccessful();

    expect(Client::query()->whereKey($productClient->getKey())->exists())->toBeTrue();
});

it('deletes only the pruned client revocation lock and leaves its pending operation for completion', function (): void {
    $clientId = (string) clientRevokedDaysAgo($this, 91)->getKey();
    $otherClientId = (string) clientRevokedDaysAgo($this, 89)->getKey();
    $operationId = (string) Str::uuid7();
    PendingRevocationsService::ensureClientLock($clientId);
    PendingRevocationsService::ensureClientLock($otherClientId);
    PendingRevocationsService::query()->insert([
        'id' => $operationId, 'client_id' => $clientId, 'grant_id' => (string) Str::uuid7(),
        'user_identifier' => '1', 'reason' => 'user', 'leased_until' => now('UTC')->addMinute(), 'created_at' => now('UTC'),
    ]);
    $statements = [];
    DB::listen(static function (QueryExecuted $query) use (&$statements): void {
        if ($query->connection->transactionLevel() > 0
            && preg_match('/^(?:select \* from .?oauth_client_metadata|delete from .?oauth_refresh_tokens)/', $query->sql) === 1) {
            $statements[] = $query->sql;
        }
    });

    $this->artisan('mcp-oauth:prune-revoked')->assertSuccessful();

    expect(PendingRevocationsService::query()->pluck('id')->all())->toEqualCanonicalizing([$operationId, $otherClientId])
        ->and($statements[0] ?? null)->toMatch('/^select \* from .?oauth_client_metadata.? where .?client_id.? = \?/')
        ->and($statements[1] ?? null)->toMatch('/^delete from .?oauth_refresh_tokens.? /');
});

it('reconciles early and late approvals in one run regardless of a legacy cached cursor', function (): void {
    $this->grantStore()->seed($liveGrant = new GrantRecordData(
        id: (string) Str::uuid7(), clientId: (string) Str::uuid7(), userIdentifier: '1',
        isRevoked: false, scopes: ['mcp:read'], authorizedAt: null, lastUsedAt: null,
    ));
    $this->grantStore()->seed($earliestGrant = new GrantRecordData(
        id: (string) Str::uuid7(), clientId: (string) Str::uuid7(), userIdentifier: '1',
        isRevoked: false, scopes: ['mcp:read'], authorizedAt: null, lastUsedAt: null,
    ));
    $openApproval = consentRecord(['client_id' => $liveGrant->clientId, 'grant_id' => $liveGrant->id]);
    $template = $openApproval->getAttributes();
    $batch = [];

    foreach (range(1, 1000) as $index) {
        $grant = $index === 1 ? $earliestGrant : $liveGrant;
        $batch[] = [
            ...$template, 'id' => sprintf('00000000-0000-7000-8000-%012d', $index),
            'client_id' => $grant->clientId, 'grant_id' => $grant->id,
        ];
    }

    foreach (array_chunk($batch, 50) as $rows) {
        DB::table('oauth_consent_records')->insert($rows);
    }

    $orphan = consentRecord(['grant_id' => (string) Str::uuid7()]);
    Cache::forever('mcp-oauth:retention:v1:open-approval-cursor', '00000000-0000-7000-8000-000000000500');

    $this->grantStore()->revoke($earliestGrant->id, null, RevocationReasonEnum::User);
    $store = Mockery::mock(GrantStoreContract::class);
    $store->shouldReceive('find')->once()->with($liveGrant->id)->andReturn($liveGrant);
    $store->shouldReceive('find')->once()->with($earliestGrant->id)->andReturn($this->grantStore()->find($earliestGrant->id));
    $store->shouldReceive('find')->once()->with($orphan->grant_id)->andReturnNull();
    $store->shouldReceive('purgeRevokedBefore')->once()->andReturn(0);
    app()->instance(GrantStoreContract::class, $store);

    $this->artisan('mcp-oauth:prune-revoked')->assertSuccessful();

    $earliest = OAuthConsentRecord::query()->where('grant_id', $earliestGrant->id)->sole();
    expect($earliest->retention_until?->toIso8601String())->toBe(now('UTC')->addDays(90)->toIso8601String())
        ->and($orphan->fresh()?->retention_until?->toIso8601String())->toBe(now('UTC')->addDays(90)->toIso8601String())
        ->and($openApproval->fresh()?->retention_until)->toBeNull()
        ->and(GrantBindingsService::query()->where('grant_id', $earliestGrant->id)->value('revocation_reason'))->toBe(RevocationReasonEnum::User->value);
});

it('asks a batch-capable store for at most 1,000 distinct grants at a time', function (): void {
    $revokedGrant = grantRevokedDaysAgo($this, 3);
    $revokedApproval = consentRecord(['grant_id' => $revokedGrant->id]);
    $orphan = consentRecord(['grant_id' => 'ffffffff-ffff-7fff-bfff-ffffffffffff']);
    $template = $revokedApproval->getAttributes();
    $openGrants = [];
    $approvals = [];

    foreach (range(1, 1000) as $index) {
        $grantId = sprintf('00000000-0000-7000-8000-%012d', $index);
        $openGrants[$grantId] = new GrantRecordData($grantId, $revokedGrant->clientId, '1', false, [], null, null);
        $approvals[] = [...$template, 'id' => $grantId, 'grant_id' => $grantId];
    }

    foreach (array_chunk($approvals, 50) as $rows) {
        DB::table('oauth_consent_records')->insert($rows);
    }

    $duplicate = consentRecord(['grant_id' => array_key_first($openGrants)]);
    $store = Mockery::mock(BatchGrantLookupContract::class);
    $store->shouldReceive('findMany')->once()->with(array_keys($openGrants))->andReturn($openGrants);
    $store->shouldReceive('findMany')->once()->with([$revokedGrant->id, $orphan->grant_id])
        ->andReturn([$revokedGrant->id => $this->grantStore()->find($revokedGrant->id)]);
    $store->shouldReceive('find')->once()->with($orphan->grant_id)->andReturnNull();
    $store->shouldReceive('purgeRevokedBefore')->once()->andReturn(0);
    app()->instance(GrantStoreContract::class, $store);

    $this->artisan('mcp-oauth:prune-revoked')->assertSuccessful();

    expect($duplicate->fresh()?->retention_until)->toBeNull()
        ->and(OAuthConsentRecord::query()->whereNull('retention_until')->count())->toBe(1001)
        ->and($revokedApproval->fresh()?->retention_until?->toIso8601String())->toBe(now('UTC')->addDays(87)->toIso8601String())
        ->and($orphan->fresh()?->retention_until?->toIso8601String())->toBe(now('UTC')->addDays(90)->toIso8601String());
});

it('keeps an active grant and its approval when the batch has no record keyed by its ID', function (bool $omitGrant): void {
    $grant = new GrantRecordData((string) Str::uuid7(), (string) Str::uuid7(), '1', false, [], null, null);
    $this->grantStore()->seed($grant);
    $approval = consentRecord(['grant_id' => $grant->id, 'client_id' => $grant->clientId]);
    $binding = GrantBindingsService::query()->where('grant_id', $grant->id);
    $before = (clone $binding)->sole();

    $store = Mockery::mock(BatchGrantLookupContract::class);
    $store->shouldReceive('findMany')->once()->with([$grant->id])->andReturn($omitGrant ? [] : [$grant]);
    $store->shouldReceive('find')->once()->with($grant->id)->andReturn($grant);
    $store->shouldReceive('purgeRevokedBefore')->once()->andReturn(0);
    app()->instance(GrantStoreContract::class, $store);

    $this->artisan('mcp-oauth:prune-revoked')->assertSuccessful();

    expect($approval->fresh()?->retention_until)->toBeNull()
        ->and($binding->sole())->toEqual($before);
})->with(['omitted grant' => true, 'unkeyed grant' => false]);

it('reports the purge and dispatches McpRevokedRecordsPurgedEvent', function (): void {
    Event::fake([McpRevokedRecordsPurgedEvent::class]);
    $this->enableOAuth();
    clientRevokedDaysAgo($this, 91);
    grantRevokedDaysAgo($this, 91);
    consentRecord(['decision' => 'denied', 'retention_until' => now('UTC')->subDay()]);

    $this->artisan('mcp-oauth:prune-revoked')
        ->expectsOutput('Purged 1 clients, 1 grants and 1 consent records revoked before '.now('UTC')->subDays(90)->toIso8601String().'.')
        ->assertSuccessful();

    Event::assertDispatched(McpRevokedRecordsPurgedEvent::class, static fn (McpRevokedRecordsPurgedEvent $event): bool => $event->clientCount === 1
        && $event->grantCount === 1
        && $event->consentRecordCount === 1
        && $event->cutoff == now('UTC')->subDays(90)->toDateTimeImmutable());
});

it('only counts with --dry-run, and leaves the product grants alone', function (): void {
    Event::fake([McpRevokedRecordsPurgedEvent::class]);
    $this->enableOAuth();
    $client = clientRevokedDaysAgo($this, 91);
    $grant = grantRevokedDaysAgo($this, 91);
    $denial = consentRecord(['decision' => 'denied', 'retention_until' => now('UTC')->subDay()]);

    $this->artisan('mcp-oauth:prune-revoked', ['--dry-run' => true])
        ->expectsOutput('Would purge 1 clients and 1 consent records revoked before '.now('UTC')->subDays(90)->toIso8601String().'; product grants are purged only for real.')
        ->assertSuccessful();

    expect(Client::query()->whereKey($client->getKey())->exists())->toBeTrue()
        ->and($this->grantStore()->find($grant->id))->not->toBeNull()
        ->and(OAuthConsentRecord::query()->whereKey($denial->getKey())->exists())->toBeTrue();
    Event::assertNotDispatched(McpRevokedRecordsPurgedEvent::class);
});

it('previews consent records that will expire when the prune reconciles their grants', function (): void {
    $expiredGrant = grantRevokedDaysAgo($this, 91);
    $boundaryGrant = grantRevokedDaysAgo($this, 90);
    $this->travelTo(now()->microsecond(500_000));
    $expiredApproval = consentRecord(['grant_id' => $expiredGrant->id]);
    $secondExpiredApproval = consentRecord(['grant_id' => $expiredGrant->id]);
    $boundaryApproval = consentRecord(['grant_id' => $boundaryGrant->id]);
    $orphanApproval = consentRecord(['grant_id' => (string) Str::uuid7()]);
    $expiredDenial = consentRecord(['decision' => 'denied', 'retention_until' => now('UTC')->subDay()]);

    $this->artisan('mcp-oauth:prune-revoked', ['--dry-run' => true])
        ->expectsOutputToContain('Would purge 0 clients and 3 consent records')
        ->assertSuccessful();

    expect($expiredApproval->fresh()?->retention_until)->toBeNull()
        ->and($secondExpiredApproval->fresh()?->retention_until)->toBeNull()
        ->and($boundaryApproval->fresh()?->retention_until)->toBeNull()
        ->and($orphanApproval->fresh()?->retention_until)->toBeNull()
        ->and($expiredDenial->fresh())->not->toBeNull();

    $this->artisan('mcp-oauth:prune-revoked')
        ->expectsOutputToContain('and 3 consent records')
        ->assertSuccessful();

    expect($expiredApproval->fresh())->toBeNull()
        ->and($secondExpiredApproval->fresh())->toBeNull()
        ->and($expiredDenial->fresh())->toBeNull()
        ->and($boundaryApproval->fresh())->not->toBeNull()
        ->and($orphanApproval->fresh())->not->toBeNull();
});

it('previews the grant binding sweep after the expired clients and their bindings are removed', function (): void {
    $client = clientRevokedDaysAgo($this, 91);
    $clientGrant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), '1', false, [], null, null);
    $this->grantStore()->seed($clientGrant);
    $expiredGrant = grantRevokedDaysAgo($this, 91);
    $bindingIds = [$clientGrant->id, $expiredGrant->id];
    GrantBindingsService::query()->whereIn('grant_id', $bindingIds)->update(['revoked_at' => now('UTC')->subDays(91)]);

    $this->artisan('mcp-oauth:prune-revoked', ['--dry-run' => true])
        ->expectsOutput('Would purge 1 grant bindings.')
        ->assertSuccessful();

    expect(GrantBindingsService::query()->whereIn('grant_id', $bindingIds)->count())->toBe(2);

    $this->artisan('mcp-oauth:prune-revoked')
        ->expectsOutput('Purged 1 grant bindings.')
        ->assertSuccessful();

    expect(GrantBindingsService::query()->whereIn('grant_id', $bindingIds)->count())->toBe(0);
});

it('follows revoked_retention_days', function (): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.revoked_retention_days', 30);
    $client = clientRevokedDaysAgo($this, 31);

    $this->artisan('mcp-oauth:prune-revoked')->assertSuccessful();

    expect(Client::query()->whereKey($client->getKey())->exists())->toBeFalse();
});

it('keeps thirty-day history only when the product opts its store in', function (bool $hasHistory): void {
    $this->enableOAuth();
    $this->freezeSecond();
    config()->set('mcp-oauth.revoked_retention_days', 7);
    $recent = grantRevokedDaysAgo($this, 29);
    $boundary = grantRevokedDaysAgo($this, 30);
    $older = grantRevokedDaysAgo($this, 31);

    if ($hasHistory) {
        app()->instance(GrantStoreContract::class, new ExtendedGrantStore($this->grantStore()));
    }

    $this->artisan('mcp-oauth:prune-revoked')->assertSuccessful();

    expect($this->grantStore()->find($recent->id) !== null)->toBe($hasHistory)
        ->and($this->grantStore()->find($boundary->id) !== null)->toBe($hasHistory)
        ->and($this->grantStore()->find($older->id))->toBeNull();
})->with([true, false]);

// --- mcp-oauth:prune-unused-clients ---------------------------------------------

/**
 * A DCR client registered the given number of hours ago.
 */
function clientRegisteredHoursAgo(AuthorizeFlowTestCase $testCase, int $hours): Client
{
    $client = $testCase->createClient();
    $client->forceFill(['created_at' => now('UTC')->subHours($hours)->setTimezone(date_default_timezone_get())])->save();

    return $client;
}

it('prunes dynamically registered clients never authorised after 24 hours, and nothing else', function (string $registrationSource): void {
    Event::fake([McpUnusedClientsPrunedEvent::class]);
    $this->enableOAuth();
    $unused = clientRegisteredHoursAgo($this, 25);
    OAuthClientMetadata::query()->where('client_id', $unused->getKey())->update(['registration_source' => $registrationSource]);
    $fresh = clientRegisteredHoursAgo($this, 23);
    $authorised = clientRegisteredHoursAgo($this, 25);
    $this->grantStore()->seed(new GrantRecordData(
        id: (string) Str::uuid7(), clientId: (string) $authorised->getKey(), userIdentifier: '1',
        isRevoked: true, scopes: ['mcp:read'], authorizedAt: null, lastUsedAt: null,
    ));
    $inRetention = clientRegisteredHoursAgo($this, 25);
    OAuthClientMetadata::query()->where('client_id', $inRetention->getKey())->update(['revoked_at' => now('UTC')->subDay()]);
    $productClient = clientRegisteredHoursAgo($this, 25);
    OAuthClientMetadata::query()->where('client_id', $productClient->getKey())->delete();

    $this->artisan('mcp-oauth:prune-unused-clients')
        ->expectsOutput('Pruned 1 unused clients registered before '.now('UTC')->subHours(24)->toIso8601String().'.')
        ->assertSuccessful();

    expect(Client::query()->whereKey($unused->getKey())->exists())->toBeFalse()
        ->and(OAuthClientMetadata::query()->where('client_id', $unused->getKey())->exists())->toBeFalse()
        ->and(Client::query()->whereKey([$fresh->getKey(), $authorised->getKey(), $inRetention->getKey(), $productClient->getKey()])->count())->toBe(4);
    Event::assertDispatched(McpUnusedClientsPrunedEvent::class, static fn (McpUnusedClientsPrunedEvent $event): bool => $event->count === 1
        && $event->cutoff == now('UTC')->subHours(24)->toDateTimeImmutable());
})->with(['dcr', 'cimd']);

it('keeps a client the boundary has not passed: 23 and 24 hours kept, 25 pruned', function (int $hours, bool $isPruned): void {
    $this->enableOAuth();
    $client = clientRegisteredHoursAgo($this, $hours);

    $this->artisan('mcp-oauth:prune-unused-clients')->assertSuccessful();

    expect(Client::query()->whereKey($client->getKey())->exists())->toBe(! $isPruned);
})->with([
    '23 hours' => [23, false],
    '24 hours' => [24, false],
    '25 hours' => [25, true],
]);

it('never prunes a client a user once authorised, after its revoked grant is purged (#31 review B1)', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['user' => $user] = $this->obtainAuthorizationCode($client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());
    $this->grantStore()->revoke($grant->id, (string) $user->getKey(), RevocationReasonEnum::User);

    $this->travel(91)->days();
    $this->artisan('mcp-oauth:prune-revoked')->assertSuccessful();

    expect($this->grantStore()->find($grant->id))->toBeNull();

    $this->artisan('mcp-oauth:prune-unused-clients')->assertSuccessful();

    expect(Client::query()->whereKey($client->getKey())->exists())->toBeTrue();
});

it('marks a client authorised at its first approval and keeps that date on re-consent', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $firstAuthorizedAt = fn (): mixed => OAuthClientMetadata::query()->where('client_id', $client->getKey())->value('first_authorized_at');

    expect($firstAuthorizedAt())->toBeNull();

    ['user' => $user] = $this->obtainAuthorizationCode($client);
    $firstApproval = $firstAuthorizedAt();
    $this->travel(1)->days();
    $this->obtainAuthorizationCode($client, $user);

    expect($firstApproval)->not->toBeNull()
        ->and($firstAuthorizedAt())->toEqual($firstApproval);
});

it('only counts unused clients with --dry-run', function (): void {
    Event::fake([McpUnusedClientsPrunedEvent::class]);
    $this->enableOAuth();
    $unused = clientRegisteredHoursAgo($this, 25);

    $this->artisan('mcp-oauth:prune-unused-clients', ['--dry-run' => true])
        ->expectsOutput('Would prune 1 unused clients registered before '.now('UTC')->subHours(24)->toIso8601String().'.')
        ->assertSuccessful();

    expect(Client::query()->whereKey($unused->getKey())->exists())->toBeTrue();
    Event::assertNotDispatched(McpUnusedClientsPrunedEvent::class);
});

it('deletes client metadata whose Passport client was deleted outside the package, the cascade a foreign key cannot give', function (): void {
    $this->enableOAuth();
    $kept = clientRegisteredHoursAgo($this, 1);
    $deletedOutside = clientRegisteredHoursAgo($this, 1);
    $deletedOutsideId = (string) $deletedOutside->getKey();
    DB::table('oauth_clients')->where('id', $deletedOutsideId)->delete();

    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('Orphaned client metadata: 1 (mcp-oauth:prune-unused-clients deletes them)');
    $this->artisan('mcp-oauth:prune-unused-clients', ['--dry-run' => true])
        ->expectsOutput('Would delete 1 client metadata rows whose Passport client is gone.')
        ->assertSuccessful();
    expect(OAuthClientMetadata::query()->where('client_id', $deletedOutsideId)->exists())->toBeTrue();

    $this->artisan('mcp-oauth:prune-unused-clients')
        ->expectsOutput('Deleted 1 client metadata rows whose Passport client is gone.')
        ->assertSuccessful();

    expect(OAuthClientMetadata::query()->pluck('client_id')->all())->toBe([(string) $kept->getKey()])
        ->and(OAuthClientMetadata::orphaned()->count())->toBe(0);
    $this->artisan('mcp-oauth:check')->expectsOutput('Orphaned client metadata: 0');
});

it('deletes an orphan\'s Passport credentials with its metadata, so none is left outside export and erasure', function (): void {
    $this->enableOAuth();
    $orphan = clientRegisteredHoursAgo($this, 1);
    $orphanId = (string) $orphan->getKey();
    DB::table('oauth_access_tokens')->insert(['id' => 'orphan-token', 'user_id' => 7, 'client_id' => $orphanId, 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
    DB::table('oauth_refresh_tokens')->insert(['id' => 'orphan-refresh', 'access_token_id' => 'orphan-token', 'revoked' => false, 'expires_at' => now()->addDay()]);
    DB::table('oauth_auth_codes')->insert(['id' => 'orphan-code', 'user_id' => 7, 'client_id' => $orphanId, 'scopes' => '[]', 'revoked' => false, 'expires_at' => now()->addMinute()]);
    DB::table('oauth_clients')->where('id', $orphanId)->delete();

    $liveClientId = (string) clientRegisteredHoursAgo($this, 1)->getKey();
    DB::table('oauth_access_tokens')->insert(['id' => 'live-token', 'user_id' => 7, 'client_id' => $liveClientId, 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
    DB::table('oauth_refresh_tokens')->insert(['id' => 'live-refresh', 'access_token_id' => 'live-token', 'revoked' => false, 'expires_at' => now()->addDay()]);

    $this->artisan('mcp-oauth:prune-unused-clients')->assertSuccessful();

    expect(DB::table('oauth_refresh_tokens')->where('id', 'live-refresh')->exists())->toBeTrue()
        ->and(OAuthClientMetadata::query()->where('client_id', $orphanId)->exists())->toBeFalse()
        ->and(DB::table('oauth_access_tokens')->where('client_id', $orphanId)->exists())->toBeFalse()
        ->and(DB::table('oauth_refresh_tokens')->where('id', 'orphan-refresh')->exists())->toBeFalse()
        ->and(DB::table('oauth_auth_codes')->where('client_id', $orphanId)->exists())->toBeFalse();
});

it('keeps the metadata of a client the product\'s client model hides with a global scope', function (): void {
    $this->enableOAuth();
    $hidden = clientRegisteredHoursAgo($this, 1);
    $clientModel = Passport::clientModel();

    try {
        Passport::useClientModel((new class extends Client
        {
            protected static function booted(): void
            {
                self::addGlobalScope('hidden', static fn ($query) => $query->whereRaw('1 = 0'));
            }
        })::class);

        $this->artisan('mcp-oauth:prune-unused-clients')
            ->expectsOutput('Deleted 0 client metadata rows whose Passport client is gone.')
            ->assertSuccessful();
    } finally {
        Passport::useClientModel($clientModel);
    }

    expect(OAuthClientMetadata::query()->where('client_id', $hidden->getKey())->exists())->toBeTrue();
});

it('keeps an orphan\'s metadata when its client is restored under the same id before the delete', function (): void {
    $this->enableOAuth();
    $restored = clientRegisteredHoursAgo($this, 1);
    $restoredId = (string) $restored->getKey();
    $clientRow = (array) DB::table('oauth_clients')->where('id', $restoredId)->sole();
    DB::table('oauth_clients')->where('id', $restoredId)->delete();
    $isRestored = false;
    // The product restores the client right after the prune selected the orphan.
    DB::listen(static function (QueryExecuted $query) use ($clientRow, &$isRestored): void {
        if (! $isRestored && str_starts_with(strtolower($query->sql), 'select') && str_contains($query->sql, 'not exists')) {
            $isRestored = true;
            DB::table('oauth_clients')->insert($clientRow);
        }
    });

    $this->artisan('mcp-oauth:prune-unused-clients')
        ->expectsOutput('Deleted 0 client metadata rows whose Passport client is gone.')
        ->assertSuccessful();

    expect($isRestored)->toBeTrue()
        ->and(OAuthClientMetadata::query()->where('client_id', $restoredId)->exists())->toBeTrue();
});

it('rolls back an orphan\'s metadata delete when its client reappears after it', function (): void {
    $this->enableOAuth();
    $restored = clientRegisteredHoursAgo($this, 1);
    $restoredId = (string) $restored->getKey();
    $clientRow = (array) DB::table('oauth_clients')->where('id', $restoredId)->sole();
    DB::table('oauth_clients')->where('id', $restoredId)->delete();
    $isRestored = false;
    // Seen by the final locking read, as a restore committed while the metadata
    // DELETE waited for a lock is on PostgreSQL (the two-session test below).
    DB::listen(static function (QueryExecuted $query) use ($clientRow, &$isRestored): void {
        if (! $isRestored && str_starts_with(strtolower($query->sql), 'delete') && str_contains($query->sql, 'oauth_client_metadata')) {
            $isRestored = true;
            DB::table('oauth_clients')->insert($clientRow);
        }
    });

    $this->artisan('mcp-oauth:prune-unused-clients')
        ->expectsOutput('Deleted 0 client metadata rows whose Passport client is gone.')
        ->assertSuccessful();

    expect($isRestored)->toBeTrue()
        ->and(OAuthClientMetadata::query()->where('client_id', $restoredId)->exists())->toBeTrue();
});

it('refuses to prune when a Passport model uses another connection, before deleting anything', function (string $model): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $orphanId = (string) clientRegisteredHoursAgo($this, 1)->getKey();
    DB::table('oauth_clients')->where('id', $orphanId)->delete();
    config(['database.connections.prune_split' => ['driver' => 'sqlite', 'database' => ':memory:']]);
    $models = [Passport::clientModel(), Passport::tokenModel(), Passport::refreshTokenModel(), Passport::authCodeModel()];

    try {
        match ($model) {
            'client' => Passport::useClientModel((new class extends Client
            {
                protected $connection = 'prune_split';
            })::class),
            'access token' => Passport::useTokenModel((new class extends Token
            {
                protected $connection = 'prune_split';
            })::class),
            'refresh token' => Passport::useRefreshTokenModel((new class extends RefreshToken
            {
                protected $connection = 'prune_split';
            })::class),
            'authorization code' => Passport::useAuthCodeModel((new class extends AuthCode
            {
                protected $connection = 'prune_split';
            })::class),
        };

        expect(fn () => Artisan::call('mcp-oauth:prune-unused-clients'))
            ->toThrow(LogicException::class, 'MCP OAuth client pruning requires Passport and its client metadata to share a database connection.');
        $this->artisan('mcp-oauth:check')
            ->expectsOutput('Passport, MCP OAuth and Laravel Access must use the default database connection.')
            ->assertFailed();
    } finally {
        [$clientModel, $tokenModel, $refreshTokenModel, $authCodeModel] = $models;
        Passport::useClientModel($clientModel);
        Passport::useTokenModel($tokenModel);
        Passport::useRefreshTokenModel($refreshTokenModel);
        Passport::useAuthCodeModel($authCodeModel);
        DB::purge('prune_split');
    }

    expect(OAuthClientMetadata::query()->where('client_id', $orphanId)->exists())->toBeTrue();
})->with(['client', 'access token', 'refresh token', 'authorization code']);

it('rolls back an orphan\'s credential deletes when a later statement fails, and leaves no transaction open', function (): void {
    $this->enableOAuth();
    $orphanId = (string) clientRegisteredHoursAgo($this, 1)->getKey();
    DB::table('oauth_auth_codes')->insert(['id' => 'orphan-code', 'user_id' => 7, 'client_id' => $orphanId, 'scopes' => '[]', 'revoked' => false, 'expires_at' => now()->addMinute()]);
    DB::table('oauth_clients')->where('id', $orphanId)->delete();
    DB::connection()->beforeExecuting(static function (string $sql): void {
        if (str_starts_with(strtolower($sql), 'delete') && str_contains($sql, 'oauth_client_metadata')) {
            throw new RuntimeException('metadata delete failed');
        }
    });

    expect(fn () => Artisan::call('mcp-oauth:prune-unused-clients'))->toThrow(RuntimeException::class, 'metadata delete failed')
        ->and(DB::transactionLevel())->toBe(0)
        ->and(DB::table('oauth_auth_codes')->where('id', 'orphan-code')->exists())->toBeTrue()
        ->and(OAuthClientMetadata::query()->where('client_id', $orphanId)->exists())->toBeTrue();
});

it('rolls back and closes the transaction when the orphan\'s COMMIT fails', function (): void {
    $this->enableOAuth();
    $orphanId = (string) clientRegisteredHoursAgo($this, 1)->getKey();
    $metadataId = (string) OAuthClientMetadata::query()->where('client_id', $orphanId)->value('id');
    DB::table('oauth_auth_codes')->insert(['id' => 'orphan-code', 'user_id' => 7, 'client_id' => $orphanId, 'scopes' => '[]', 'revoked' => false, 'expires_at' => now()->addMinute()]);
    DB::table('oauth_clients')->where('id', $orphanId)->delete();
    // A product row pointing at the metadata through a deferred foreign key:
    // SQLite checks it only at COMMIT, which then fails.
    DB::statement('pragma foreign_keys = on');
    DB::statement('create table product_client_notes (metadata_id varchar not null references oauth_client_metadata (id) deferrable initially deferred)');
    DB::table('product_client_notes')->insert(['metadata_id' => $metadataId]);

    expect(fn () => Artisan::call('mcp-oauth:prune-unused-clients'))->toThrow(PDOException::class, 'FOREIGN KEY constraint failed')
        ->and(DB::transactionLevel())->toBe(0)
        ->and(DB::connection()->getPdo()->inTransaction())->toBeFalse()
        ->and(OAuthClientMetadata::query()->where('client_id', $orphanId)->exists())->toBeTrue()
        ->and(DB::table('oauth_auth_codes')->where('id', 'orphan-code')->exists())->toBeTrue();
    Schema::drop('product_client_notes');
})->skip(fn (): bool => DB::connection()->getDriverName() !== 'sqlite', 'SQLite checks deferred foreign keys at COMMIT');

it('deletes refresh tokens whose access token Passport\'s purge removed', function (): void {
    $this->enableOAuth();
    $clientId = (string) clientRegisteredHoursAgo($this, 1)->getKey();
    DB::table('oauth_access_tokens')->insert(['id' => 'expired-token', 'user_id' => 7, 'client_id' => $clientId, 'scopes' => '[]', 'revoked' => false, 'created_at' => now()->subDays(11), 'updated_at' => now()->subDays(11), 'expires_at' => now()->subDays(10)]);
    DB::table('oauth_refresh_tokens')->insert(['id' => 'detached-refresh', 'access_token_id' => 'expired-token', 'revoked' => false, 'expires_at' => now()->subHour()]);
    Artisan::call('passport:purge');

    $this->artisan('mcp-oauth:prune-unused-clients', ['--dry-run' => true])
        ->expectsOutput('Would delete 1 refresh tokens whose access token is gone.')
        ->assertSuccessful();
    expect(DB::table('oauth_refresh_tokens')->where('id', 'detached-refresh')->exists())->toBeTrue();

    $this->artisan('mcp-oauth:prune-unused-clients')
        ->expectsOutput('Deleted 1 refresh tokens whose access token is gone.')
        ->assertSuccessful();

    expect(DB::table('oauth_refresh_tokens')->where('id', 'detached-refresh')->exists())->toBeFalse();
});

it('attributes credentials of deleted clients to no one, and prunes all of them, registered or not', function (): void {
    $this->enableOAuth();
    $registeredClientId = (string) clientRegisteredHoursAgo($this, 1)->getKey();
    $productClientId = (string) Str::uuid();
    DB::table('oauth_clients')->insert(['id' => $productClientId, 'name' => 'Product client', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false]);

    foreach (['registered' => $registeredClientId, 'product' => $productClientId] as $kind => $clientId) {
        DB::table('oauth_access_tokens')->insert(['id' => "{$kind}-token", 'user_id' => 7, 'client_id' => $clientId, 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
        DB::table('oauth_refresh_tokens')->insert(['id' => "{$kind}-refresh", 'access_token_id' => "{$kind}-token", 'revoked' => false, 'expires_at' => now()->addDay()]);
        DB::table('oauth_auth_codes')->insert(['id' => str_pad("{$kind}-code", 80, 'x'), 'user_id' => 7, 'client_id' => $clientId, 'scopes' => '[]', 'revoked' => false, 'expires_at' => now()->addMinute()]);
    }

    DB::table('oauth_clients')->whereIn('id', [$registeredClientId, $productClientId])->delete();

    // The deleted clients named the provider; without them the key names no one.
    $export = app(McpOAuthExporter::class)->export('7', (string) Str::uuid());
    $report = app(McpOAuthEraser::class)->erase('7', (string) Str::uuid(), McpOAuthEraser::DELETE, dryRun: true);

    expect($export['oauth_access_tokens']['rows'])->toBe([])
        ->and($report->changed())->toBe(0);

    // The preview counts the refresh tokens its own deletes will detach.
    $this->artisan('mcp-oauth:prune-unused-clients', ['--dry-run' => true])
        ->expectsOutput('Would delete 4 codes and access tokens whose client is gone.')
        ->expectsOutput('Would delete 2 refresh tokens whose access token is gone.')
        ->assertSuccessful();

    $this->artisan('mcp-oauth:prune-unused-clients')
        ->expectsOutput('Deleted 4 codes and access tokens whose client is gone.')
        ->expectsOutput('Deleted 2 refresh tokens whose access token is gone.')
        ->assertSuccessful();

    expect(DB::table('oauth_access_tokens')->count())->toBe(0)
        ->and(DB::table('oauth_refresh_tokens')->count())->toBe(0)
        ->and(DB::table('oauth_auth_codes')->count())->toBe(0);
});

it('reports export and erasure as unknown in mcp-oauth:check when the clients cannot be read', function (): void {
    $this->unwireProduct();
    Schema::drop('oauth_refresh_tokens');
    Schema::drop('oauth_access_tokens');
    Schema::drop('oauth_auth_codes');
    Schema::drop('oauth_clients');

    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('Export and erasure: unknown (the query failed with SQLSTATE ')
        ->expectsOutputToContain('Passport token binding column [oauth_access_tokens.grant_binding_id] is missing.')
        ->assertFailed();
});

it('tells in mcp-oauth:check whether export and erasure can attribute credentials, and how to fix it', function (): void {
    $this->unwireProduct();

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('Export and erasure: ready for user provider [users]')
        ->expectsOutputToContain('Note: before changing the user provider of providerless Passport clients, revoke or prune their existing tokens');

    config(['auth.providers.customers' => ['driver' => 'eloquent', 'model' => TestUser::class]]);
    DB::table('oauth_clients')->insert(['id' => (string) Str::uuid(), 'name' => 'Customer portal', 'provider' => 'customers', 'redirect_uris' => '[]', 'grant_types' => '[]', 'revoked' => false]);

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('Export and erasure: refused, a user key may name more than one person')
        ->expectsOutputToContain('Keep only clients of [users] in this Passport database')
        ->assertSuccessful();
});

it('deletes an orphan\'s credentials that a global scope on Passport\'s models hides', function (): void {
    $this->enableOAuth();
    $orphanId = (string) clientRegisteredHoursAgo($this, 1)->getKey();
    DB::table('oauth_access_tokens')->insert(['id' => 'revoked-token', 'user_id' => 7, 'client_id' => $orphanId, 'scopes' => '[]', 'revoked' => true, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
    DB::table('oauth_refresh_tokens')->insert(['id' => 'revoked-refresh', 'access_token_id' => 'revoked-token', 'revoked' => true, 'expires_at' => now()->addDay()]);
    DB::table('oauth_auth_codes')->insert(['id' => 'revoked-code', 'user_id' => 7, 'client_id' => $orphanId, 'scopes' => '[]', 'revoked' => true, 'expires_at' => now()->addMinute()]);
    DB::table('oauth_clients')->where('id', $orphanId)->delete();
    $models = [Passport::tokenModel(), Passport::refreshTokenModel(), Passport::authCodeModel()];

    try {
        Passport::useTokenModel((new class extends Token
        {
            protected static function booted(): void
            {
                self::addGlobalScope('active', static fn ($query) => $query->where('revoked', false));
            }
        })::class);
        Passport::useRefreshTokenModel((new class extends RefreshToken
        {
            protected static function booted(): void
            {
                self::addGlobalScope('active', static fn ($query) => $query->where('revoked', false));
            }
        })::class);
        Passport::useAuthCodeModel((new class extends AuthCode
        {
            protected static function booted(): void
            {
                self::addGlobalScope('active', static fn ($query) => $query->where('revoked', false));
            }
        })::class);

        $this->artisan('mcp-oauth:prune-unused-clients')->assertSuccessful();
    } finally {
        [$tokenModel, $refreshTokenModel, $authCodeModel] = $models;
        Passport::useTokenModel($tokenModel);
        Passport::useRefreshTokenModel($refreshTokenModel);
        Passport::useAuthCodeModel($authCodeModel);
    }

    expect(DB::transactionLevel())->toBe(0)
        ->and(OAuthClientMetadata::query()->where('client_id', $orphanId)->exists())->toBeFalse()
        ->and(DB::table('oauth_access_tokens')->where('id', 'revoked-token')->exists())->toBeFalse()
        ->and(DB::table('oauth_refresh_tokens')->where('id', 'revoked-refresh')->exists())->toBeFalse()
        ->and(DB::table('oauth_auth_codes')->where('id', 'revoked-code')->exists())->toBeFalse();
});

it('deletes a heavily used orphan in batches with a bounded number of bound values per statement', function (): void {
    $this->enableOAuth();
    $orphanId = (string) clientRegisteredHoursAgo($this, 1)->getKey();
    $tokenCount = 1500;

    foreach (array_chunk(range(1, $tokenCount), 250) as $tokenNumbers) {
        DB::table('oauth_access_tokens')->insert(array_map(static fn (int $tokenNumber): array => [
            'id' => "bulk-token-{$tokenNumber}", 'user_id' => 7, 'client_id' => $orphanId, 'scopes' => '[]', 'revoked' => false,
            'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour(),
        ], $tokenNumbers));
        DB::table('oauth_refresh_tokens')->insert(array_map(static fn (int $tokenNumber): array => [
            'id' => "bulk-refresh-{$tokenNumber}", 'access_token_id' => "bulk-token-{$tokenNumber}", 'revoked' => false, 'expires_at' => now()->addDay(),
        ], $tokenNumbers));
    }

    DB::table('oauth_clients')->where('id', $orphanId)->delete();
    $largestBindingCount = 0;
    DB::listen(static function (QueryExecuted $query) use (&$largestBindingCount): void {
        $largestBindingCount = max($largestBindingCount, count($query->bindings));
    });

    $this->artisan('mcp-oauth:prune-unused-clients')
        ->expectsOutput('Deleted 1 client metadata rows whose Passport client is gone.')
        ->assertSuccessful();

    // PostgreSQL refuses more than 65,535 bound values, so a batch of 1,000 keys is the most a statement binds.
    expect($largestBindingCount)->toBe(1000)
        ->and(DB::table('oauth_access_tokens')->where('client_id', $orphanId)->count())->toBe(0)
        ->and(DB::table('oauth_refresh_tokens')->where('id', 'like', 'bulk-refresh-%')->count())->toBe(0);
});

it('reports the orphan count as unknown and fails when an installed OAuth table is missing', function (): void {
    $this->unwireProduct();
    Schema::drop('oauth_client_metadata');

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('OAuth: off')
        ->expectsOutputToContain('Orphaned client metadata: unknown (an OAuth table is missing or not visible to this database user: SQLSTATE ')
        ->expectsOutput('Table [oauth_client_metadata] is missing or not visible.')
        ->assertFailed();
});

it('counts the inventory when the catalog hides a readable clients table, instead of calling it missing', function (): void {
    $this->unwireProduct();
    // A view is readable but absent from the table catalog, like a table the
    // database user may read but not list.
    Schema::rename('oauth_clients', 'oauth_clients_base');
    DB::statement('create view oauth_clients as select * from oauth_clients_base');

    try {
        $this->artisan('mcp-oauth:check')
            ->expectsOutput('Orphaned client metadata: 0')
            ->assertSuccessful();
    } finally {
        DB::statement('drop view oauth_clients');
        Schema::rename('oauth_clients_base', 'oauth_clients');
    }
});

it('keeps a client authorised or put in retention after the prune selected it (#31 review M1)', function (string $change): void {
    $this->enableOAuth();
    $hookedGrantStore = new HookedGrantStore($this->grantStore());
    app()->instance(GrantStoreContract::class, $hookedGrantStore);
    $client = clientRegisteredHoursAgo($this, 25);
    $unusedClient = clientRegisteredHoursAgo($this, 25);
    // A user approves the client (or an admin blocks it) once the prune has read it as unused.
    $hookedGrantStore->afterNextEverAuthorized = static fn () => OAuthClientMetadata::query()
        ->where('client_id', $client->getKey())
        ->update([$change => now('UTC')]);

    $this->artisan('mcp-oauth:prune-unused-clients')
        ->expectsOutput('Pruned 1 unused clients registered before '.now('UTC')->subHours(24)->toIso8601String().'.')
        ->assertSuccessful();

    expect(Client::query()->whereKey($client->getKey())->exists())->toBeTrue()
        ->and(Client::query()->whereKey($unusedClient->getKey())->exists())->toBeFalse();
})->with(['first_authorized_at', 'revoked_at']);

it('prunes unused clients across more than one chunk of 100', function (): void {
    $this->enableOAuth();
    $hookedGrantStore = new HookedGrantStore($this->grantStore());
    app()->instance(GrantStoreContract::class, $hookedGrantStore);

    foreach (range(1, 120) as $clientNumber) {
        clientRegisteredHoursAgo($this, 25);
    }

    $this->artisan('mcp-oauth:prune-unused-clients')
        ->expectsOutput('Pruned 120 unused clients registered before '.now('UTC')->subHours(24)->toIso8601String().'.')
        ->assertSuccessful();

    // One everAuthorized() question per chunk, never the whole table at once.
    expect(Client::query()->count())->toBe(0)
        ->and($hookedGrantStore->everAuthorizedBatchSizes)->toBe([100, 20]);
});

// --- mcp-oauth:check --------------------------------------------------------------

it('reports OAuth off as a healthy state', function (): void {
    $this->unwireProduct();

    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('OAuth: off')
        ->assertSuccessful();
});

it('reports an unbound admin switch as off and asks for the binding', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $this->app->offsetUnset(AdminSwitchContract::class);

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('OAuth: off')
        ->expectsOutput('Admin setting: unbound (off)')
        ->expectsOutput('Bind AdminSwitchContract to supply the product default and let administrators turn OAuth off.')
        ->assertSuccessful();
});

it('explains why a retired published key keeps OAuth off in the readiness command', function (string $key): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    config()->set($key, null);

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('OAuth: off')
        ->expectsOutput('Admin setting: on')
        ->expectsOutput("Remove {$key} from the product config and rebuild the config cache before enabling OAuth.")
        ->assertSuccessful();
})->with(['mcp-oauth.enabled', 'mcp-oauth.cimd.enabled']);

it('reports the admin setting as off, unreadable or on without asking for a binding', function (FakeAdminSwitch $adminSwitch, string $state, string $oauthState): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    // No server reset: the switch is resolved on every read.
    $this->app->instance(AdminSwitchContract::class, $adminSwitch);

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('OAuth: '.$oauthState)
        ->expectsOutput('Admin setting: '.$state)
        ->doesntExpectOutput('Bind AdminSwitchContract to supply the product default and let administrators turn OAuth off.')
        ->assertSuccessful();
})->with([
    'off' => [new FakeAdminSwitch(isEnabled: false), 'off', 'off'],
    'throwing' => [new FakeAdminSwitch(isEnabled: true, throwsOnRead: true), 'unreadable', 'off'],
    'on' => [new FakeAdminSwitch(isEnabled: true), 'on', 'on'],
]);

it('fails readiness when a required client organisation trigger catalog cannot be read', function (): void {
    $this->unwireProduct();
    DB::connection()->beforeExecuting(static function (string $sql): void {
        if (preg_match('/tbl_name = \?|information_schema\.TRIGGERS|pg_trigger/', $sql) === 1) {
            $driverException = new PDOException('catalog refused');
            (new ReflectionProperty(Exception::class, 'code'))->setValue($driverException, '42501');

            throw new QueryException('testing', $sql, [], $driverException);
        }
    });

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('Client organisation trigger: unknown (the query failed with SQLSTATE 42501)')
        ->expectsOutput('Expected client organisation trigger is unknown (the query failed with SQLSTATE 42501).')
        ->assertFailed();
});

it('reads the ownership trigger from the prefixed Passport primary instead of its replica', function (): void {
    $previousDefault = DB::getDefaultConnection();
    $previousPassport = config('passport.connection');
    config([
        'database.connections.trigger_catalog' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => 'catalog_', 'foreign_key_constraints' => true],
        'passport.connection' => 'trigger_catalog',
    ]);
    DB::setDefaultConnection('trigger_catalog');

    try {
        TestGrantCeiling::createSchema();
        Schema::create('users', static fn (Blueprint $table) => $table->id());
        Schema::create('oauth_access_tokens', static function (Blueprint $table): void {
            $table->uuid('grant_binding_id');
            $table->string('audience', 512)->nullable();
            $table->uuid('client_id')->index();
        });
        Schema::create('oauth_auth_codes', static fn (Blueprint $table) => $table->uuid('client_id')->index());

        foreach (glob(__DIR__.'/../../database/migrations/*.php') as $migrationFile) {
            (require $migrationFile)->up();
        }
        DB::connection()->setReadPdo(new PDO('sqlite::memory:'));

        $this->artisan('mcp-oauth:check')->expectsOutput('Client organisation trigger: installed')->assertSuccessful();
    } finally {
        DB::setDefaultConnection($previousDefault);
        config()->set('passport.connection', $previousPassport);
        DB::purge('trigger_catalog');
    }
});

it('reports usable Passport keys even with OAuth off', function (): void {
    $this->enableOAuth();
    $this->unwireProduct();

    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('OAuth: off')
        ->expectsOutputToContain('Passport keys: env, usable')
        ->assertSuccessful();
});

it('reports a ready server with its issuer, resource and key source', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('OAuth: on')
        ->expectsOutputToContain('Issuer: https://mcp-oauth.test')
        ->expectsOutputToContain('Resource: https://mcp-oauth.test/mcp')
        ->expectsOutputToContain('Passport keys: env, usable')
        ->expectsOutputToContain('Foreign Passport routes: none')
        ->expectsOutputToContain('laravel/mcp OAuth routes: none')
        ->expectsOutputToContain('Package routes: served at the origin')
        ->assertSuccessful();
});

it('uses the shared readiness probe to report the Passport key status', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $probeConfig = new Repository(config()->all());
    $probeConfig->set('passport.private_key', '');
    $probeServer = new McpOAuthServer($probeConfig, new FakeAdminSwitch(isEnabled: true));
    $this->app->instance(McpOAuthReadiness::class, new McpOAuthReadiness($probeServer));

    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('OAuth: on')
        ->expectsOutputToContain('Passport keys: env, missing or unusable')
        ->assertFailed();
});

it('fails when OAuth is on but the package routes are not served at the origin', function (): void {
    $this->enableOAuth();
    Route::prefix('api')->group(static fn () => McpOAuthRoutes::register());
    Route::getRoutes()->refreshNameLookups();

    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('Package routes: GET https://mcp-oauth.test/oauth/authorize is not served')
        ->assertFailed();
});

it('fails when OAuth is on but the Passport keys are missing', function (): void {
    $this->enableOAuth();
    config()->set('passport.private_key', '');
    config()->set('passport.public_key', '');
    $missingKeyDirectory = sys_get_temp_dir().'/mcp-oauth-check-no-keys-'.uniqid('', true);
    mkdir($missingKeyDirectory, 0700);
    Passport::loadKeysFrom($missingKeyDirectory);

    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('Passport keys: file, missing or unusable')
        ->assertFailed();
});

it('fails beside a foreign Passport route', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    Route::get('oauth/device', static fn (): string => 'device')->name('passport.device');

    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('Foreign Passport routes: passport.device')
        ->assertFailed();
});

it('fails beside laravel/mcp\'s own OAuth routes (S13)', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    Route::get('.well-known/oauth-authorization-server/{path}', static fn (): string => '')->where('path', '.*')->name('mcp.oauth.authorization-server.nested');
    Route::getRoutes()->refreshNameLookups();

    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('laravel/mcp OAuth routes: mcp.oauth.authorization-server.nested')
        ->assertFailed();
});

it('reports an incomplete env key pair as env keys that are not usable', function (): void {
    $this->enableOAuth();
    config()->set('passport.private_key', '');

    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('Passport keys: env, missing or unusable')
        ->assertFailed();
});

it('tells a missing or hidden table apart from another failing inventory query', function (string $sqlState, string $report): void {
    $this->unwireProduct();
    // Both tables exist; the inventory query itself fails with this SQLSTATE.
    DB::connection()->beforeExecuting(static function (string $sql) use ($sqlState): void {
        if (str_contains($sql, 'count(*)') && str_contains($sql, 'oauth_client_metadata')) {
            $driverException = new PDOException('refused');
            (new ReflectionProperty(Exception::class, 'code'))->setValue($driverException, $sqlState);

            throw new QueryException('testing', $sql, [], $driverException);
        }
    });

    $this->artisan('mcp-oauth:check')
        ->expectsOutput("Orphaned client metadata: unknown ({$report})")
        ->assertSuccessful();
})->with([
    'a permission refused' => ['42501', 'the query failed with SQLSTATE 42501'],
    'a MySQL or MariaDB missing table' => ['42S02', 'an OAuth table is missing or not visible to this database user: SQLSTATE 42S02'],
    'a PostgreSQL missing relation' => ['42P01', 'an OAuth table is missing or not visible to this database user: SQLSTATE 42P01'],
]);

it('checks the key type of the configured Passport session provider', function (string $keyType, bool $isSupported): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();

    $userModel = new class extends User
    {
        public function getKeyType()
        {
            return config('auth.providers.oauth_users.test_key_type');
        }
    };
    config([
        'passport.guard' => 'oauth_session',
        'auth.guards.oauth_session' => ['driver' => 'session', 'provider' => 'oauth_users'],
        'auth.providers.oauth_users' => ['driver' => 'eloquent', 'model' => $userModel::class, 'test_key_type' => $keyType],
    ]);

    $check = $this->artisan('mcp-oauth:check');

    if ($isSupported) {
        $check->assertSuccessful();
    } else {
        $check->expectsOutput('The Passport session user model must use integer user identifiers.')->assertFailed();
    }
})->with([
    'UUID keys are unsupported' => ['string', false],
    'integer aliases are supported' => ['integer', true],
]);

it('fails without a session guard for consent, and only while OAuth is on', function (?string $driver): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    Auth::viaRequest('stateless', static fn (): null => null);
    config([
        'passport.guard' => 'consent',
        'auth.guards.consent' => $driver === null ? null : ['driver' => $driver, 'provider' => 'users'],
    ]);
    $message = 'mcp-oauth needs [passport.guard] to name a session (stateful) guard: consent signs the user in between authorize and approve.';

    $this->artisan('mcp-oauth:check')->expectsOutput($message)->assertFailed();

    app()->instance(AdminSwitchContract::class, new FakeAdminSwitch(isEnabled: false));

    $this->artisan('mcp-oauth:check')->doesntExpectOutput($message)->assertSuccessful();
})->with(['a token guard' => ['stateless'], 'an undefined guard' => [null]]);

it('warns about a cache store that forgets consent requests and an issuer in upper case', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $cacheWarning = 'The array cache store forgets a consent request before the user can approve it, so every approval gets a 403. Use a database or Redis store.';
    $issuerWarning = 'Write the scheme and host of APP_URL in lower case: clients compare the issuer as an exact string.';

    $this->artisan('mcp-oauth:check')->expectsOutput($cacheWarning)->doesntExpectOutput($issuerWarning)->assertSuccessful();

    config(['cache.default' => 'file', 'app.url' => 'HTTPS://MCP-OAuth.test']);

    $this->artisan('mcp-oauth:check')->doesntExpectOutput($cacheWarning)->expectsOutput($issuerWarning);
});

it('warns about a default port in the issuer', function (string $appUrl, bool $isWarned): void {
    config(['app.url' => $appUrl]);
    $warning = 'Leave the default port out of APP_URL: clients compare the issuer as an exact string.';
    $check = $this->artisan('mcp-oauth:check');

    $isWarned ? $check->expectsOutput($warning) : $check->doesntExpectOutput($warning);
})->with([
    'https with 443' => ['https://mcp-oauth.test:443', true],
    'http with 80' => ['http://localhost:80', true],
    'a port of its own' => ['https://mcp-oauth.test:8443', false],
    'http with 443' => ['http://localhost:443', false],
    'no port' => ['https://mcp-oauth.test', false],
]);

it('reports a Passport connection separate from the OAuth and Access database', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $previousPassport = config('passport.connection');
    config([
        'database.connections.separate_passport' => ['driver' => 'sqlite', 'database' => ':memory:'],
        'passport.connection' => 'separate_passport',
    ]);

    try {
        $this->artisan('mcp-oauth:check')
            ->expectsOutput('Passport, MCP OAuth and Laravel Access must use the default database connection.')
            ->assertFailed();
    } finally {
        config()->set('passport.connection', $previousPassport);
    }
});

it('reports missing Laravel Access columns before serving OAuth', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    Schema::table('resource_grants', static fn (Blueprint $table) => $table->dropColumn('subject_kind'));

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('Laravel Access column [resource_grants.subject_kind] is missing.')
        ->assertFailed();
});

it('checks each Access column and retains package schema errors when both schemas are incomplete', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    (require __DIR__.'/../../database/migrations/2026_12_02_100000_create_oauth_grant_bindings_table.php')->down();
    Schema::drop('resource_grants');
    Schema::drop('principals');
    Schema::table('oauth_consent_records', static fn (Blueprint $table) => $table->dropColumn('locale'));

    $check = $this->artisan('mcp-oauth:check')
        ->expectsOutput('Column [oauth_consent_records.locale] is missing.');

    foreach ([
        'principals' => ['id', 'type', 'user_id', 'organisation_id', 'owner_principal_id', 'deactivated_at', 'expires_at'],
        'resource_grants' => ['principal_id', 'subject_kind', 'organisation_id', 'effect', 'revoked_at', 'starts_at', 'expires_at'],
    ] as $table => $columns) {
        foreach ($columns as $column) {
            $check->expectsOutput("Laravel Access column [{$table}.{$column}] is missing.");
        }
    }

    $check->assertFailed();
});

it('reports a missing configured Passport binding column and accepts the legacy column when selected', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    Schema::table('oauth_access_tokens', static fn (Blueprint $table) => $table->renameColumn('grant_binding_id', 'api_key_id'));

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('Passport token binding column [oauth_access_tokens.grant_binding_id] is missing. Set mcp-oauth.grant_binding_column to the installed column or add the configured column.')
        ->assertFailed();

    config()->set('mcp-oauth.grant_binding_column', 'api_key_id');
    $this->artisan('mcp-oauth:check')->assertSuccessful();
});

it('fails mcp-oauth:check without the Passport token audience column, which the token endpoint writes', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    Schema::table('oauth_access_tokens', static fn (Blueprint $table) => $table->dropColumn('audience'));

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('Passport token audience column [oauth_access_tokens.audience] is missing. Add it with the host-owned binding migration.')
        ->assertFailed();
});

it('fails mcp-oauth:check when Passport is told not to rotate refresh tokens', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $this->artisan('mcp-oauth:check')->assertSuccessful();
    $originalSetting = Passport::$revokeRefreshTokenAfterUse;
    Passport::$revokeRefreshTokenAfterUse = false;

    try {
        $this->artisan('mcp-oauth:check')
            ->expectsOutput('Remove Passport::$revokeRefreshTokenAfterUse = false: MCP OAuth always rotates refresh tokens, so the setting does not apply.')
            ->assertFailed();

        // Without the product MCP flag Passport's own server runs and the host owns rotation.
        config()->set('mcp-oauth.mcp_enabled', null);
        $this->artisan('mcp-oauth:check')
            ->doesntExpectOutputToContain('revokeRefreshTokenAfterUse')
            ->assertSuccessful();
    } finally {
        Passport::$revokeRefreshTokenAfterUse = $originalSetting;
    }
});

it('fails readiness with OAuth off when the Passport binding and Access columns are missing', function (): void {
    Schema::table('oauth_access_tokens', static fn (Blueprint $table) => $table->renameColumn('grant_binding_id', 'api_key_id'));
    Schema::table('resource_grants', static fn (Blueprint $table) => $table->dropColumn('subject_kind'));
    Schema::table('oauth_client_metadata', static fn (Blueprint $table) => $table->dropColumn(['spec_revision', 'application_type']));

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('OAuth: off')
        ->expectsOutput('Column [oauth_client_metadata.spec_revision] is missing.')
        ->expectsOutput('Column [oauth_client_metadata.application_type] is missing.')
        ->expectsOutput('Passport token binding column [oauth_access_tokens.grant_binding_id] is missing. Set mcp-oauth.grant_binding_column to the installed column or add the configured column.')
        ->expectsOutput('Laravel Access column [resource_grants.subject_kind] is missing.')
        ->assertFailed();
});

it('rejects short Passport binding and Access columns before enabling OAuth', function (): void {
    Schema::table('oauth_access_tokens', static fn (Blueprint $table) => $table->renameColumn('grant_binding_id', 'previous_binding_id'));
    Schema::table('resource_grants', static fn (Blueprint $table) => $table->dropColumn(['subject_kind', 'revoked_at']));
    Schema::table('resource_grants', static fn (Blueprint $table) => $table->text('revoked_at')->nullable());

    if (DB::connection()->getDriverName() === 'sqlite') {
        DB::statement('ALTER TABLE oauth_access_tokens ADD grant_binding_id varchar(16)');
        DB::statement('ALTER TABLE resource_grants ADD subject_kind varchar(8)');
    } else {
        Schema::table('oauth_access_tokens', static fn (Blueprint $table) => $table->string('grant_binding_id', 16)->nullable());
        Schema::table('resource_grants', static fn (Blueprint $table) => $table->string('subject_kind', 8));
    }

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('Passport token binding column [oauth_access_tokens.grant_binding_id] must store a UUID or bigint, found [varchar(16)].')
        ->expectsOutput('Laravel Access column [resource_grants.subject_kind] must have type [varchar(16)] or a wider string, found [varchar(8)].')
        ->expectsOutput('Laravel Access column [resource_grants.revoked_at] must have type [datetime], found [text].')
        ->assertFailed();
});

it('accepts a bigint Passport binding and wider Access string columns', function (): void {
    Schema::table('oauth_access_tokens', static fn (Blueprint $table) => $table->renameColumn('grant_binding_id', 'previous_binding_id'));
    Schema::table('oauth_access_tokens', static fn (Blueprint $table) => $table->unsignedBigInteger('grant_binding_id')->nullable());

    if (DB::connection()->getDriverName() === 'sqlite') {
        Schema::table('resource_grants', static fn (Blueprint $table) => $table->dropColumn('subject_kind'));
        DB::statement('ALTER TABLE resource_grants ADD subject_kind varchar(20)');
    }

    $this->artisan('mcp-oauth:check')->assertSuccessful();
});

it('accepts the Access grant-effect enum and rejects incompatible storage', function (): void {
    $this->artisan('mcp-oauth:check')->assertSuccessful();

    $hasNativeEnum = DB::connection() instanceof MySqlConnection;
    Schema::table('resource_grants', static function (Blueprint $table) use ($hasNativeEnum): void {
        if ($hasNativeEnum) {
            $table->enum('effect', ['allow', 'deny', 'preview'])->change();

            return;
        }

        $table->text('effect')->change();
    });

    $this->artisan('mcp-oauth:check')
        ->expectsOutputToContain('Laravel Access column [resource_grants.effect] must have type [varchar(96)]')
        ->assertFailed();
});

it('reports when the Passport token columns cannot be inspected', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $connection = Passport::token()->getConnection();
    $tokenColumns = $connection->getSchemaGrammar()->compileColumns(null, 'oauth_access_tokens');
    $connection->beforeExecuting(static function (string $sql) use ($tokenColumns): void {
        if ($sql === $tokenColumns) {
            throw new QueryException('testing', $sql, [], new PDOException('Permission denied', 42501));
        }
    });

    $this->artisan('mcp-oauth:check')
        ->expectsOutput('Unable to inspect Passport token table [oauth_access_tokens] (SQLSTATE 42501).')
        ->assertFailed();
});
