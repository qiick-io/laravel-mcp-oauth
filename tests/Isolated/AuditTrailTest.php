<?php

declare(strict_types=1);

use GuzzleHttp\Psr7\ServerRequest;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Actions\BlockClientAction;
use Qiick\McpOAuth\Actions\BlockRedirectHostAction;
use Qiick\McpOAuth\Actions\PruneUnusedClientsAction;
use Qiick\McpOAuth\Actions\RevokeAuthCodeTokensAction;
use Qiick\McpOAuth\Actions\RevokeConnectedAppAction;
use Qiick\McpOAuth\Actions\RevokeTokenAction;
use Qiick\McpOAuth\Actions\SwitchMcpOAuthAction;
use Qiick\McpOAuth\Actions\UnblockRedirectHostAction;
use Qiick\McpOAuth\Bridge\FamilyRevokingRefreshTokenRepository;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpClientBlockedEvent;
use Qiick\McpOAuth\Events\McpConsentApprovedEvent;
use Qiick\McpOAuth\Events\McpConsentDeniedEvent;
use Qiick\McpOAuth\Events\McpGrantRevokedEvent;
use Qiick\McpOAuth\Events\McpOAuthEnabledEvent;
use Qiick\McpOAuth\Events\McpRedirectHostBlockedEvent;
use Qiick\McpOAuth\Events\McpRedirectHostUnblockedEvent;
use Qiick\McpOAuth\Events\McpTokenRevokedEvent;
use Qiick\McpOAuth\Internal\NullAuditLogger;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Models\OAuthAuthCodeExchange;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\PendingRevocationsService;
use Qiick\McpOAuth\Testing\FakeAuditLogger;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\HookedGrantStore;
use Qiick\McpOAuth\Tests\Support\TestUser;

uses(AuthorizeFlowTestCase::class);

/**
 * The package writes audit entries through the product's AuditLoggerContract.
 * The entries contain ids and hosts and omit token material.
 */
beforeEach(function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $this->auditLogger = new FakeAuditLogger;
    app()->instance(AuditLoggerContract::class, $this->auditLogger);
});

it('records a consent approval and a denial, naming the client and its redirect host (S78)', function (): void {
    $client = $this->createClient();
    ['user' => $user] = $this->obtainAuthorizationCode($client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());

    $page = $this->actingAs($user)->get($this->authorizeUrl($client), ['X-Inertia' => 'true']);
    $this->delete('/oauth/authorize', ['auth_token' => $page->json('props.authToken')]);

    expect($this->auditLogger->entries)->toBe([
        ['event' => 'oauth_consent_approved', 'causer' => (string) $user->getKey(), 'grantId' => $grant?->id, 'properties' => [
            'client_id' => (string) $client->getKey(),
            'redirect_host' => 'app.example',
            'scopes' => ['mcp:read'],
            'resources' => ['news'],
        ]],
        ['event' => 'oauth_consent_denied', 'causer' => (string) $user->getKey(), 'grantId' => null, 'properties' => [
            'client_id' => (string) $client->getKey(),
            'redirect_host' => 'app.example',
        ]],
    ]);
});

it('records switching OAuth on and off', function (): void {
    $admin = $this->createUser();

    app(SwitchMcpOAuthAction::class)->execute(true, $admin, static fn (): null => null);
    app(SwitchMcpOAuthAction::class)->execute(false, null, static fn (): null => null);

    expect($this->auditLogger->entries)->toBe([
        ['event' => 'mcp_oauth_enabled', 'causer' => (string) $admin->getKey(), 'grantId' => null, 'properties' => []],
        ['event' => 'mcp_oauth_disabled', 'causer' => null, 'grantId' => null, 'properties' => []],
    ]);
});

it('records a client block, a host block and an unblock', function (): void {
    $admin = $this->createUser();
    $client = $this->createClient(['https://other.example/callback']);

    app(BlockClientAction::class)->execute($client, $admin);
    $blockedHost = app(BlockRedirectHostAction::class)->execute('evil.example', $admin, isSubdomainMatched: false);
    app(UnblockRedirectHostAction::class)->execute($blockedHost, $admin);

    expect($this->auditLogger->entries)->toBe([
        ['event' => 'oauth_client_blocked', 'causer' => (string) $admin->getKey(), 'grantId' => null, 'properties' => ['client_id' => (string) $client->getKey()]],
        ['event' => 'oauth_redirect_host_blocked', 'causer' => (string) $admin->getKey(), 'grantId' => null, 'properties' => ['host' => 'evil.example', 'match_mode' => 'exact']],
        ['event' => 'oauth_redirect_host_unblocked', 'causer' => (string) $admin->getKey(), 'grantId' => null, 'properties' => ['host' => 'evil.example']],
    ]);
});

it('starts consent retention only for the blocked client', function (): void {
    $this->freezeSecond();
    $blockedClient = $this->createClient();
    $otherClient = $this->createClient();
    $this->obtainAuthorizationCode($blockedClient);
    $otherApproval = OAuthConsentRecord::query()->sole()->replicate();
    $otherApproval->forceFill(['client_id' => $otherClient->getKey(), 'grant_id' => (string) Str::uuid7()])->save();

    app(BlockClientAction::class)->execute($blockedClient, $this->createUser());

    expect(OAuthConsentRecord::query()->where('client_id', $blockedClient->getKey())->sole()->retention_until?->toDateTimeString())
        ->toBe(now('UTC')->addDays(90)->toDateTimeString())
        ->and(OAuthConsentRecord::query()->where('client_id', $otherClient->getKey())->sole()->retention_until)->toBeNull();
});

it('records a revoke from Connected apps', function (): void {
    $user = $this->createUser();
    $client = $this->createClient();
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), (string) $user->getKey(), false, ['mcp:read'], new DateTimeImmutable, null);
    $this->grantStore()->seed($grant);

    app(RevokeConnectedAppAction::class)->execute($grant, $user);
    $operationId = $this->auditLogger->entries[0]['properties']['operation_id'] ?? null;

    expect($this->auditLogger->entries)->toBe([
        ['event' => 'oauth_grant_revoked', 'causer' => (string) $user->getKey(), 'grantId' => $grant->id, 'properties' => ['client_id' => (string) $client->getKey(), 'redirect_host' => null, 'reason' => 'user', 'operation_id' => $operationId]],
    ])
        ->and(Str::isUuid($operationId))->toBeTrue()
        // The operation row is gone with the commit that recorded the entry.
        ->and(DB::table('oauth_pending_revocations')->whereNotNull('grant_id')->exists())->toBeFalse();
});

it('writes to a no-op logger when the product binds none', function (): void {
    app()->forgetInstance(AuditLoggerContract::class);

    app(SwitchMcpOAuthAction::class)->execute(false, null, static fn (): null => null);

    expect(app(AuditLoggerContract::class))->toBeInstanceOf(NullAuditLogger::class);
});

// --- Failure semantics --------------------------------------

/**
 * A product sink that fails while it is down, as a full disk or a lost
 * connection would, and records into `$recorded` once it is back. The router
 * keeps its controllers between requests in a test, so the same sink must
 * serve the retry.
 */
function throwingAuditLogger(FakeAuditLogger $recorded = new FakeAuditLogger): AuditLoggerContract
{
    return new class($recorded) implements AuditLoggerContract
    {
        public bool $isDown = true;

        public function __construct(public readonly FakeAuditLogger $recorded) {}

        public function record(string $event, ?Authenticatable $causer, ?string $grantId, array $properties): void
        {
            if ($this->isDown) {
                throw new RuntimeException('The audit sink is down.');
            }

            $this->recorded->record($event, $causer, $grantId, $properties);
        }
    };
}

/**
 * A refresh token and the grant it is bound to, for the RFC 7009 path.
 *
 * @return array{refresh_token: string, user_id: string}
 */
function auditedTokensFor(AuthorizeFlowTestCase $testCase, Client $client): array
{
    ['code' => $code, 'user' => $user] = $testCase->obtainAuthorizationCode($client);
    $response = $testCase->withHeaders(['Accept' => 'application/json'])
        ->post('/oauth/token', $testCase->codeExchange($client, $code))
        ->assertOk();

    return ['refresh_token' => (string) $response->json('refresh_token'), 'user_id' => (string) $user->getKey()];
}

it('leaves the switch unwritten and silent when the audit sink fails', function (): void {
    Event::fake([McpOAuthEnabledEvent::class]);
    app()->instance(AuditLoggerContract::class, throwingAuditLogger());
    $writes = new ArrayObject;

    expect(fn () => app(SwitchMcpOAuthAction::class)->execute(true, null, static function (bool $isEnabled) use ($writes): void {
        $writes->append($isEnabled);
    }))->toThrow(RuntimeException::class, 'The audit sink is down.');

    expect($writes->getArrayCopy())->toBe([]);
    Event::assertNotDispatched(McpOAuthEnabledEvent::class);
});

it('keeps a host blocked when the audit of its unblock fails, so the unblock can be retried', function (): void {
    Event::fake([McpRedirectHostUnblockedEvent::class]);
    $admin = $this->createUser();
    $blockedHost = app(BlockRedirectHostAction::class)->execute('evil.example', $admin, isSubdomainMatched: false);
    $auditLogger = throwingAuditLogger($this->auditLogger);
    app()->instance(AuditLoggerContract::class, $auditLogger);

    expect(fn () => app(UnblockRedirectHostAction::class)->execute($blockedHost, $admin))->toThrow(RuntimeException::class);

    expect(OAuthBlockedRedirectHost::query()->whereKey($blockedHost->getKey())->exists())->toBeTrue();
    Event::assertNotDispatched(McpRedirectHostUnblockedEvent::class);

    $auditLogger->isDown = false;
    app(UnblockRedirectHostAction::class)->execute(OAuthBlockedRedirectHost::query()->findOrFail($blockedHost->getKey()), $admin);

    expect(OAuthBlockedRedirectHost::query()->count())->toBe(0)
        ->and(array_column($this->auditLogger->entries, 'event'))->toBe(['oauth_redirect_host_blocked', 'oauth_redirect_host_unblocked']);
});

it('writes no denial evidence when its audit fails, and exactly one on the retry', function (): void {
    Event::fake([McpConsentDeniedEvent::class]);
    $client = $this->createClient();
    $page = $this->actingAs($this->createUser())->get($this->authorizeUrl($client), ['X-Inertia' => 'true'])->assertOk();
    $auditLogger = throwingAuditLogger();
    app()->instance(AuditLoggerContract::class, $auditLogger);

    $this->delete('/oauth/authorize', ['auth_token' => $page->json('props.authToken')])->assertServerError();

    expect(OAuthConsentRecord::query()->count())->toBe(0);
    Event::assertNotDispatched(McpConsentDeniedEvent::class);

    $auditLogger->isDown = false;
    $this->delete('/oauth/authorize', ['auth_token' => $page->json('props.authToken')])->assertRedirect();

    expect(OAuthConsentRecord::query()->where('decision', 'denied')->count())->toBe(1);
});

it('records no approval when its audit fails', function (): void {
    Event::fake([McpConsentApprovedEvent::class]);
    $client = $this->createClient();
    $page = $this->actingAs($this->createUser())->get($this->authorizeUrl($client), ['X-Inertia' => 'true'])->assertOk();
    app()->instance(AuditLoggerContract::class, throwingAuditLogger());

    $this->post('/oauth/authorize', ['auth_token' => $page->json('props.authToken'), 'scopes' => ['mcp:read'], 'role' => 'editor', 'resources' => ['news']])
        ->assertServerError();

    expect(OAuthConsentRecord::query()->count())->toBe(0)
        ->and(Passport::authCode()->newQuery()->count())->toBe(0)
        ->and(OAuthAuthCodeExchange::query()->count())->toBe(0)
        ->and(OAuthClientMetadata::query()->where('client_id', $client->getKey())->value('first_authorized_at'))->toBeNull();
    Event::assertNotDispatched(McpConsentApprovedEvent::class);
});

it('blocks nothing when the audit of a client or host block fails', function (): void {
    Event::fake([McpClientBlockedEvent::class, McpRedirectHostBlockedEvent::class]);
    $admin = $this->createUser();
    $client = $this->createClient();
    app()->instance(AuditLoggerContract::class, throwingAuditLogger());

    expect(fn () => app(BlockClientAction::class)->execute($client, $admin))->toThrow(RuntimeException::class)
        ->and(fn () => app(BlockRedirectHostAction::class)->execute('evil.example', $admin, isSubdomainMatched: false))->toThrow(RuntimeException::class);

    expect($client->fresh()?->getAttribute('revoked'))->toBeFalse()
        ->and(OAuthBlockedRedirectHost::query()->count())->toBe(0);
    Event::assertNotDispatched(McpClientBlockedEvent::class);
    Event::assertNotDispatched(McpRedirectHostBlockedEvent::class);
});

it('keeps the refresh row for an audited retry when the RFC 7009 grant store committed on its own', function (bool $shouldMarkRefreshRevoked): void {
    Event::fake([McpGrantRevokedEvent::class, McpTokenRevokedEvent::class]);
    $client = $this->createClient();
    ['refresh_token' => $refreshToken, 'user_id' => $userIdentifier] = auditedTokensFor($this, $client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $userIdentifier);
    $auditLogger = throwingAuditLogger($this->auditLogger);
    app()->instance(AuditLoggerContract::class, $auditLogger);

    $this->withHeaders(['Accept' => 'application/json'])
        ->post('/oauth/revoke', ['token' => $refreshToken, 'client_id' => (string) $client->getKey()])
        ->assertServerError();

    expect($this->grantStore()->find($grant->id)?->revocationReason)->toBe(RevocationReasonEnum::Client)
        ->and(Passport::token()->newQuery()->where('revoked', true)->count())->toBe(0)
        ->and(Passport::refreshToken()->newQuery()->count())->toBe(1);
    Event::assertNotDispatched(McpGrantRevokedEvent::class);
    Event::assertNotDispatched(McpTokenRevokedEvent::class);

    if ($shouldMarkRefreshRevoked) {
        Passport::refreshToken()->newQuery()->update(['revoked' => true]);
    }

    // The retry finds the grant and records the revoke once.
    $auditLogger->isDown = false;
    $this->withHeaders(['Accept' => 'application/json'])
        ->post('/oauth/revoke', ['token' => $refreshToken, 'client_id' => (string) $client->getKey()])
        ->assertOk();

    expect($this->grantStore()->activeFor((string) $client->getKey(), $userIdentifier))->toBeNull()
        ->and(array_column($this->auditLogger->entries, 'event'))->toBe(['oauth_consent_approved', 'oauth_grant_revoked']);
    Event::assertDispatched(McpTokenRevokedEvent::class);
})->with(['same token retried' => false, 'row marked revoked between attempts' => true]);

it('does not create an RFC 7009 audit entry for a grant another writer revoked first', function (): void {
    $client = $this->createClient();
    ['refresh_token' => $refreshToken, 'user_id' => $userIdentifier] = auditedTokensFor($this, $client);
    $grantStore = $this->grantStore();
    $grant = $grantStore->activeFor((string) $client->getKey(), $userIdentifier);
    $hookedGrantStore = new HookedGrantStore($grantStore);
    $hookedGrantStore->beforeRevoke = static function (string $grantId) use ($grantStore, $userIdentifier): void {
        $grantStore->revoke($grantId, $userIdentifier, RevocationReasonEnum::User);
    };
    app()->instance(GrantStoreContract::class, $hookedGrantStore);

    $this->withHeaders(['Accept' => 'application/json'])
        ->post('/oauth/revoke', ['token' => $refreshToken, 'client_id' => (string) $client->getKey()])
        ->assertOk();

    expect($grantStore->find($grant->id)?->revocationReason)->toBe(RevocationReasonEnum::User)
        ->and(array_column($this->auditLogger->entries, 'event'))->toBe(['oauth_consent_approved'])
        ->and(Passport::refreshToken()->newQuery()->exists())->toBeFalse();
});

it('reports the original RFC 7009 write failure when another writer changed the grant', function (bool $shouldPurgeGrant): void {
    $client = $this->createClient();
    ['refresh_token' => $refreshToken] = auditedTokensFor($this, $client);
    $grantStore = $this->grantStore();
    $hookedGrantStore = new HookedGrantStore($grantStore);
    $hookedGrantStore->beforeRevoke = static function (string $grantId) use ($grantStore, $shouldPurgeGrant): never {
        $grantStore->revoke($grantId, null, RevocationReasonEnum::User);

        if ($shouldPurgeGrant) {
            $grantStore->purgeRevokedBefore(now('UTC')->addSecond()->toDateTimeImmutable());
        }

        throw new RuntimeException('The concurrent grant write failed.');
    };
    app()->instance(GrantStoreContract::class, $hookedGrantStore);

    expect(fn () => app(RevokeTokenAction::class)->execute($client, $refreshToken, new ServerRequest('POST', '/oauth/revoke')))
        ->toThrow(RuntimeException::class, 'The concurrent grant write failed.');
    expect(Passport::refreshToken()->newQuery()->count())->toBe(1)
        ->and(array_column($this->auditLogger->entries, 'event'))->toBe(['oauth_consent_approved']);
})->with(['revoked for another reason' => false, 'removed entirely' => true]);

it('completes a Connected apps revoke in a later run with exactly one entry once the audit sink recovers, on a store that commits on its own', function (string $how): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $client = $this->createClient();
    ['user_id' => $userIdentifier] = auditedTokensFor($this, $client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $userIdentifier);
    $user = TestUser::query()->findOrFail($userIdentifier);
    $auditLogger = throwingAuditLogger($this->auditLogger);
    app()->instance(AuditLoggerContract::class, $auditLogger);
    Exceptions::fake();

    // The in-memory store keeps the grant revoked; the forward completion fails on the same sink.
    expect(fn () => $how === 'user'
        ? app(RevokeConnectedAppAction::class)->execute($grant, $user)
        : app(RevokeConnectedAppAction::class)->expire($grant))->toThrow(RuntimeException::class, 'The audit sink is down.');
    expect($this->grantStore()->find($grant->id)?->isRevoked)->toBeTrue()
        ->and(Passport::token()->newQuery()->where('revoked', false)->count())->toBe(0)
        ->and(Passport::refreshToken()->newQuery()->where('revoked', false)->count())->toBe(0)
        ->and(DB::table('oauth_pending_revocations')->whereNotNull('grant_id')->count())->toBe(1);
    Event::assertNotDispatched(McpGrantRevokedEvent::class);

    // While the request's lease runs, the command leaves the operation alone.
    $this->artisan('mcp-oauth:complete-revocations')->expectsOutput('Completed 0 revocations.')->assertSuccessful();
    // Once it ran out, a run while the sink is still down claims it, fails and renews the lease.
    $this->travel(301)->seconds();
    $this->artisan('mcp-oauth:complete-revocations')->assertFailed();
    $auditLogger->isDown = false;
    // A new request finds the claim held and records nothing; a run within the renewed lease neither.
    app(RevokeConnectedAppAction::class)->execute($grant, $user);
    $this->artisan('mcp-oauth:complete-revocations')->expectsOutput('Completed 0 revocations.')->assertSuccessful();
    expect(array_column($this->auditLogger->entries, 'event'))->toBe(['oauth_consent_approved']);

    $this->travel(301)->seconds();
    $connection = Passport::token()->getConnection();
    $statementsInTransaction = [];
    $connection->listen(static function (QueryExecuted $query) use (&$statementsInTransaction, $connection): void {
        if ($connection->transactionLevel() > 0) {
            $statementsInTransaction[] = $query->sql;
        }
    });
    $this->artisan('mcp-oauth:complete-revocations')->expectsOutput('Completed 1 revocations.')->assertSuccessful();
    // The completion serializes on the client's lock before it reads or writes anything else.
    expect($statementsInTransaction[0] ?? '')->toContain('oauth_client_metadata');
    $this->artisan('mcp-oauth:complete-revocations')->expectsOutput('Completed 0 revocations.')->assertSuccessful();

    $revoked = $this->auditLogger->entries[1] ?? [];
    expect(array_column($this->auditLogger->entries, 'event'))->toBe(['oauth_consent_approved', 'oauth_grant_revoked'])
        ->and($revoked)->toHaveKey('causer')
        ->and($revoked['causer'] ?? null)->toBe($how === 'user' ? $userIdentifier : null)
        ->and($revoked['properties']['reason'] ?? null)->toBe($how === 'user' ? 'user' : 'expired')
        ->and(Str::isUuid($revoked['properties']['operation_id'] ?? null))->toBeTrue()
        ->and(DB::table('oauth_pending_revocations')->whereNotNull('grant_id')->exists())->toBeFalse()
        ->and(GrantBindingsService::query()->where('grant_id', $grant->id)->whereNull('revoked_at')->exists())->toBeFalse();
    Event::assertDispatchedTimes(McpGrantRevokedEvent::class, 1);
    Event::assertDispatched(McpGrantRevokedEvent::class, static fn (McpGrantRevokedEvent $event): bool => $event->grantId === $grant->id
        && $event->actorIdentifier === ($how === 'user' ? hash_hmac('sha256', 'mcp-oauth:access-token-subject:'.$userIdentifier, (string) config('app.key')) : null) && $event->reason->value === ($how === 'user' ? 'user' : 'expired'));
})->with(['user', 'expiry']);

it('completes a Connected apps revoke forward with one entry when the audit sink fails once on a store that commits on its own', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $client = $this->createClient();
    ['user_id' => $userIdentifier] = auditedTokensFor($this, $client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $userIdentifier);
    $recorded = $this->auditLogger;
    $failure = new RuntimeException('The audit sink is down.');
    app()->instance(AuditLoggerContract::class, new class($recorded, $failure) implements AuditLoggerContract
    {
        private bool $hasFailed = false;

        public function __construct(private readonly FakeAuditLogger $recorded, private readonly RuntimeException $failure) {}

        public function record(string $event, ?Authenticatable $causer, ?string $grantId, array $properties): void
        {
            if (! $this->hasFailed) {
                $this->hasFailed = true;

                throw $this->failure;
            }

            $this->recorded->record($event, $causer, $grantId, $properties);
        }
    });
    Exceptions::fake();

    app(RevokeConnectedAppAction::class)->execute($grant, TestUser::query()->findOrFail($userIdentifier));

    expect($this->grantStore()->find($grant->id)?->isRevoked)->toBeTrue()
        ->and(Passport::token()->newQuery()->where('revoked', false)->count())->toBe(0)
        ->and(array_column($this->auditLogger->entries, 'event'))->toBe(['oauth_consent_approved', 'oauth_grant_revoked']);
    Event::assertDispatchedTimes(McpGrantRevokedEvent::class, 1);
    Exceptions::assertReported(static fn (RuntimeException $exception): bool => $exception === $failure
        && $exception->getMessage() === 'MCP OAuth connected app revocation failed (RuntimeException).');
});

it('records a grant revoke once when two Connected apps requests revoke the same grant', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $client = $this->createClient();
    ['user' => $user] = $this->obtainAuthorizationCode($client);
    // Both requests resolved the grant while it was active.
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());

    app(RevokeConnectedAppAction::class)->execute($grant, $user);
    app(RevokeConnectedAppAction::class)->execute($grant, $user);

    expect(array_column($this->auditLogger->entries, 'event'))->toBe(['oauth_consent_approved', 'oauth_grant_revoked']);
    Event::assertDispatchedTimes(McpGrantRevokedEvent::class, 1);
});

it('takes the approval lock before blocking or pruning a client', function (string $action): void {
    $client = $this->createClient();
    $client->forceFill(['created_at' => now()->subHours(25)])->save();
    $connection = $client->getConnection();
    $statements = [];
    $connection->listen(static function (QueryExecuted $query) use (&$statements, $connection): void {
        if ($connection->transactionLevel() > 0) {
            $statements[] = $query->sql;
        }
    });

    match ($action) {
        'block' => app(BlockClientAction::class)->execute($client, null),
        'prune' => app(PruneUnusedClientsAction::class)->execute(isDryRun: false),
    };

    $isSqlite = $connection->getDriverName() === 'sqlite';

    if ($isSqlite) {
        expect(array_shift($statements))->toMatch('/^update .?oauth_client_metadata.? set .?has_per_install_grants.? = \\?/');
    }

    $metadataLock = array_shift($statements);
    expect($metadataLock)->toMatch('/^select \\* from .?oauth_client_metadata.? where .?client_id.? = \\?/');

    if (! $isSqlite) {
        expect($metadataLock)->toEndWith('for update');
    }

    expect(implode("\n", $statements))->toMatch('/^(?:update|delete from) .?oauth_clients.? /m');
})->with(['block', 'prune']);

it('takes the approval lock and writes the grant before revocation writes any credential row', function (string $path, bool $hasMetadata): void {
    $this->freezeSecond();
    $client = $this->createClient();
    ['refresh_token' => $refreshToken, 'user_id' => $userIdentifier] = auditedTokensFor($this, $client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $userIdentifier);

    if (! $hasMetadata) {
        OAuthClientMetadata::query()->where('client_id', $client->getKey())->delete();
    }

    $connection = Passport::token()->getConnection();
    $refreshTokenId = (string) Passport::refreshToken()->newQuery()->value('id');
    $authCodeId = (string) OAuthAuthCodeExchange::query()->value('auth_code_id');
    $statementsInTransaction = [];
    $hookedGrantStore = new HookedGrantStore($this->grantStore());
    $hookedGrantStore->beforeRevoke = static function () use (&$statementsInTransaction): void {
        $statementsInTransaction[] = 'product grant write';
    };
    app()->instance(GrantStoreContract::class, $hookedGrantStore);
    $connection->listen(static function (QueryExecuted $query) use (&$statementsInTransaction, $connection): void {
        if ($connection->transactionLevel() > 0) {
            $statementsInTransaction[] = $query->sql;
        }
    });

    match ($path) {
        'Connected apps' => app(RevokeConnectedAppAction::class)->execute($grant, TestUser::query()->findOrFail($userIdentifier)),
        'RFC 7009' => $this->withHeaders(['Accept' => 'application/json'])
            ->post('/oauth/revoke', ['token' => $refreshToken, 'client_id' => (string) $client->getKey()])
            ->assertOk(),
        // The route already authenticated the client when its metadata disappeared.
        'RFC 7009 after authentication' => app(RevokeTokenAction::class)->execute($client, $refreshToken, new ServerRequest('POST', '/oauth/revoke')),
        'refresh reuse' => app(FamilyRevokingRefreshTokenRepository::class)->revokeFamilyForRefreshToken($refreshTokenId),
        'code reuse' => app(RevokeAuthCodeTokensAction::class)->execute($authCodeId),
    };

    $isSqlite = $connection->getDriverName() === 'sqlite';

    if ($isSqlite) {
        expect(array_shift($statementsInTransaction))->toMatch('/^update .?oauth_client_metadata.? set .?has_per_install_grants.? = \\?/');
    }

    $metadataLock = array_shift($statementsInTransaction);
    expect($metadataLock)->toMatch('/^select \\* from .?oauth_client_metadata.? where .?client_id.? = \\?/');

    if (! $isSqlite) {
        expect($metadataLock)->toEndWith('for update');
    }

    if (! $hasMetadata) {
        $fallbackLock = $statementsInTransaction[0] ?? '';
        expect($fallbackLock)->toMatch('/^select \\* from .?oauth_pending_revocations.? where .?id.? = \\? and .?grant_id.? is null/');
        expect(PendingRevocationsService::query()->where('id', $client->getKey())->whereNull('grant_id')->exists())->toBeTrue();

        if (! $isSqlite) {
            expect($fallbackLock)->toEndWith('for update');
        }
    }

    $writes = array_values(array_filter($statementsInTransaction, static fn (string $statement): bool => $statement === 'product grant write'
        || preg_match('/^(?:update|delete from) .?oauth_(?:grant_bindings|access_tokens|refresh_tokens|auth_codes|consent_records)\b/', $statement) === 1));
    $consentDeadline = now('UTC')->addDays(90)->toDateTimeString();

    expect($this->grantStore()->find($grant->id)?->isRevoked)->toBeTrue()
        ->and($writes[0] ?? null)->toBe('product grant write')
        ->and($writes[1] ?? null)->toMatch('/^update .?oauth_grant_bindings.? /')
        ->and($writes[2] ?? null)->toMatch('/^(?:update|delete from) .?oauth_refresh_tokens.? /')
        ->and(end($writes))->toMatch('/^update .?oauth_consent_records.? /')
        ->and(OAuthConsentRecord::query()->where('grant_id', $grant->id)->sole()->retention_until?->toDateTimeString())->toBe($consentDeadline);
})->with([
    'Connected apps' => ['Connected apps', true],
    'RFC 7009' => ['RFC 7009', true],
    'Connected apps without metadata' => ['Connected apps', false],
    'RFC 7009 without metadata' => ['RFC 7009 after authentication', false],
    'refresh reuse without metadata' => ['refresh reuse', false],
    'code reuse without metadata' => ['code reuse', false],
]);

/**
 * A product sink that writes on Passport's connection: its entry commits or
 * rolls back with the change, as a database activity log would.
 */
function transactionalAuditLogger(FakeAuditLogger $recorded): AuditLoggerContract
{
    return new class($recorded) implements AuditLoggerContract
    {
        public function __construct(private readonly FakeAuditLogger $recorded) {}

        public function record(string $event, ?Authenticatable $causer, ?string $grantId, array $properties): void
        {
            Passport::token()->getConnection()->afterCommit(fn () => $this->recorded->record($event, $causer, $grantId, $properties));
        }
    };
}

it('completes a revoke forward when the grant committed on its own connection and the Passport transaction then failed', function (string $path): void {
    Event::fake([McpGrantRevokedEvent::class, McpTokenRevokedEvent::class]);
    $client = $this->createClient();
    ['refresh_token' => $refreshToken, 'user_id' => $userIdentifier] = auditedTokensFor($this, $client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $userIdentifier);
    $hookedGrantStore = new HookedGrantStore($this->grantStore());
    $failure = new RuntimeException('The Passport commit failed.');
    $hookedGrantStore->afterNextRevoke = static function () use ($failure): never {
        throw $failure;
    };
    app()->instance(GrantStoreContract::class, $hookedGrantStore);
    app()->instance(AuditLoggerContract::class, transactionalAuditLogger($this->auditLogger));
    Exceptions::fake();

    match ($path) {
        'Connected apps' => app(RevokeConnectedAppAction::class)->execute($grant, TestUser::query()->findOrFail($userIdentifier)),
        'RFC 7009' => $this->withHeaders(['Accept' => 'application/json'])
            ->post('/oauth/revoke', ['token' => $refreshToken, 'client_id' => (string) $client->getKey()])
            ->assertOk(),
    };

    // The grant cannot be un-revoked, so its tokens and its one entry follow it.
    expect($this->grantStore()->activeFor((string) $client->getKey(), $userIdentifier))->toBeNull()
        ->and(Passport::token()->newQuery()->where('revoked', false)->count())->toBe(0)
        // Connected apps marks refresh tokens revoked; RFC 7009 removes them.
        ->and(Passport::refreshToken()->newQuery()->where('revoked', false)->count())->toBe(0)
        ->and(array_column($this->auditLogger->entries, 'event'))->toBe(['oauth_consent_approved', 'oauth_grant_revoked']);
    $path === 'Connected apps'
        ? Event::assertDispatchedTimes(McpGrantRevokedEvent::class, 1)
        : Event::assertDispatchedTimes(McpTokenRevokedEvent::class, 1);
    $stage = $path === 'Connected apps' ? 'connected app revocation' : 'refresh token revocation';
    Exceptions::assertReported(static fn (RuntimeException $exception): bool => $exception === $failure
        && $exception->getMessage() === "MCP OAuth {$stage} failed (RuntimeException).");
})->with(['Connected apps', 'RFC 7009']);

it('never completes forward a revoke that failed before its grant write, even once the grant went inactive meanwhile', function (): void {
    $client = $this->createClient();
    ['user' => $user] = $this->obtainAuthorizationCode($client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());
    $grantStore = $this->grantStore();
    $hookedGrantStore = new HookedGrantStore($grantStore);
    // The active-grant read fails while another request revokes the same grant.
    $hookedGrantStore->afterNextFind = static function () use ($grantStore, $grant): never {
        $grantStore->revoke($grant->id, null, RevocationReasonEnum::User);

        throw new RuntimeException('The grant store is down.');
    };
    app()->instance(GrantStoreContract::class, $hookedGrantStore);

    expect(fn () => app(RevokeConnectedAppAction::class)->execute($grant, $user))->toThrow(RuntimeException::class, 'The grant store is down.');
    expect(array_column($this->auditLogger->entries, 'event'))->toBe(['oauth_consent_approved']);
});

it('rethrows, with the grant still active, when the store fails before writing', function (string $path): void {
    $client = $this->createClient();
    ['refresh_token' => $refreshToken, 'user_id' => $userIdentifier] = auditedTokensFor($this, $client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $userIdentifier);
    $hookedGrantStore = new HookedGrantStore($this->grantStore());
    $hookedGrantStore->beforeRevoke = static function (): never {
        throw new RuntimeException('The grant store is down.');
    };
    app()->instance(GrantStoreContract::class, $hookedGrantStore);

    match ($path) {
        'Connected apps' => expect(fn () => app(RevokeConnectedAppAction::class)->execute($grant, TestUser::query()->findOrFail($userIdentifier)))
            ->toThrow(RuntimeException::class, 'The grant store is down.'),
        'RFC 7009' => $this->withHeaders(['Accept' => 'application/json'])
            ->post('/oauth/revoke', ['token' => $refreshToken, 'client_id' => (string) $client->getKey()])
            ->assertServerError(),
    };

    expect($this->grantStore()->activeFor((string) $client->getKey(), $userIdentifier)?->id)->toBe($grant?->id)
        ->and(Passport::token()->newQuery()->where('revoked', true)->count())->toBe($path === 'Connected apps' ? 1 : 0)
        ->and(Passport::refreshToken()->newQuery()->where('revoked', true)->count())->toBe($path === 'Connected apps' ? 1 : 0)
        ->and(Passport::refreshToken()->newQuery()->count())->toBe(1)
        // Nothing was revoked, so no operation is left to complete.
        ->and(DB::table('oauth_pending_revocations')->whereNotNull('grant_id')->exists())->toBeFalse();
})->with(['Connected apps', 'RFC 7009']);

// --- Mapping to the activity log ----------------

it('names the redirect host the grant was approved for on every grant revoke (S78)', function (): void {
    $client = $this->createClient();
    ['refresh_token' => $refreshToken, 'user_id' => $userIdentifier] = auditedTokensFor($this, $client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $userIdentifier);

    $this->withHeaders(['Accept' => 'application/json'])
        ->post('/oauth/revoke', ['token' => $refreshToken, 'client_id' => (string) $client->getKey()])
        ->assertOk();

    expect(array_slice($this->auditLogger->entries, 1))->toBe([
        ['event' => 'oauth_grant_revoked', 'causer' => null, 'grantId' => $grant?->id, 'properties' => [
            'client_id' => (string) $client->getKey(),
            'redirect_host' => 'app.example',
            'reason' => 'client',
        ]],
    ]);
});

it('records nothing for an RFC 7009 revoke of an access token, which leaves the grant in place', function (): void {
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    $accessToken = (string) $this->withHeaders(['Accept' => 'application/json'])
        ->post('/oauth/token', $this->codeExchange($client, $code))
        ->json('access_token');

    $this->withHeaders(['Accept' => 'application/json'])
        ->post('/oauth/revoke', ['token' => $accessToken, 'client_id' => (string) $client->getKey()])
        ->assertOk();

    expect(array_column($this->auditLogger->entries, 'event'))->toBe(['oauth_consent_approved']);
});
