<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Str;
use Laravel\Passport\Passport;
use Monolog\Formatter\NormalizerFormatter;
use Qiick\McpOAuth\Actions\RevokeConnectedAppAction;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Data\PendingRevocationData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Events\McpGrantRevokedEvent;
use Qiick\McpOAuth\Exceptions\OAuthReportException;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Services\ConnectedAppsService;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\PendingRevocationsService;
use Qiick\McpOAuth\Testing\FakeAuditLogger;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\HookedGrantStore;
use Qiick\McpOAuth\Tests\Support\TestUser;

uses(AuthorizeFlowTestCase::class);

/**
 * The Connected apps operations (PendingRevocationsService): one claimed, leased operation per
 * grant, completed by the request or, once its lease ran out, by mcp-oauth:complete-revocations,
 * with exactly one entry for the grant this operation revoked.
 */
function pendingGrant(AuthorizeFlowTestCase $testCase, bool $isRevoked = false): GrantRecordData
{
    $client = $testCase->createClient();
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), (string) (fn (): TestUser => $this->createUser())->call($testCase)->getKey(), $isRevoked, ['mcp:read'], new DateTimeImmutable, null);
    $testCase->grantStore()->seed($grant);

    return $grant;
}

/** Claims the grant's operation as a request does before its grant write, and stops there. */
function claimOperation(AuthorizeFlowTestCase $testCase, GrantRecordData $grant, RevocationReasonEnum $reason = RevocationReasonEnum::User): ?PendingRevocationData
{
    PendingRevocationsService::ensureClientLock($grant->clientId);

    return Passport::token()->getConnection()->transaction(static function () use ($testCase, $grant, $reason): ?PendingRevocationData {
        PendingRevocationsService::lockClient($grant->clientId);

        return PendingRevocationsService::claim($grant, $reason, static fn (): bool => $testCase->grantStore()->find($grant->id)?->isRevoked === false);
    });
}

function recordingAuditLogger(): FakeAuditLogger
{
    $auditLogger = new FakeAuditLogger;
    app()->instance(AuditLoggerContract::class, $auditLogger);

    return $auditLogger;
}

it('claims one leased operation per grant, only while the grant is active, and one lock row per client', function (): void {
    $this->freezeSecond();
    $grant = pendingGrant($this);
    $revoked = pendingGrant($this, isRevoked: true);

    $operation = claimOperation($this, $grant);

    expect($operation?->reason)->toBe(RevocationReasonEnum::User)
        ->and($operation?->isNew)->toBeTrue()
        ->and(PendingRevocationsService::reasonForGrant($grant->id))->toBe(RevocationReasonEnum::User)
        ->and(PendingRevocationsService::reasonForGrant($revoked->id))->toBeNull()
        // Another claim while the lease runs gets nothing, and opens no second operation.
        ->and(claimOperation($this, $grant, RevocationReasonEnum::Expired))->toBeNull()
        // A grant already revoked has nothing left for a Connected apps revoke to record.
        ->and(claimOperation($this, $revoked))->toBeNull()
        ->and(DB::table('oauth_pending_revocations')->orderBy('created_at')->get(['id', 'client_id', 'grant_id', 'user_identifier', 'reason', 'leased_until'])->map(static fn (object $row): array => (array) $row)->all())->toEqualCanonicalizing([
            ['id' => $grant->clientId, 'client_id' => $grant->clientId, 'grant_id' => null, 'user_identifier' => null, 'reason' => null, 'leased_until' => null],
            ['id' => $revoked->clientId, 'client_id' => $revoked->clientId, 'grant_id' => null, 'user_identifier' => null, 'reason' => null, 'leased_until' => null],
            ['id' => $operation?->id(), 'client_id' => $grant->clientId, 'grant_id' => $grant->id, 'user_identifier' => $grant->userIdentifier, 'reason' => 'user', 'leased_until' => now('UTC')->addSeconds(300)->format('Y-m-d H:i:s')],
        ])
        // The lock row is never an operation.
        ->and(PendingRevocationsService::isClaimed($grant->clientId))->toBeFalse()
        ->and(PendingRevocationsService::takeOver($grant->clientId, $grant->clientId, $grant->id))->toBeNull();

    PendingRevocationsService::close($grant->clientId);

    expect(DB::table('oauth_pending_revocations')->where('id', $grant->clientId)->exists())->toBeTrue();
});

it('names only the asked grants whose revocation is in progress', function (): void {
    $pending = pendingGrant($this);
    $other = pendingGrant($this);
    $active = pendingGrant($this);
    $operation = claimOperation($this, $pending);
    claimOperation($this, $other);
    $connectedApps = app(ConnectedAppsService::class);

    expect($connectedApps->pendingRevocationsOf([$active->id, $pending->id]))->toBe([$pending->id])
        ->and($connectedApps->pendingRevocationsOf([]))->toBe([]);

    PendingRevocationsService::close((string) $operation?->id());

    expect($connectedApps->pendingRevocationsOf([$active->id, $pending->id]))->toBe([]);
});

it('takes an operation over only once its lease ran out, as a new claim with its reason and age', function (): void {
    $this->freezeSecond();
    $grant = pendingGrant($this);
    $operation = claimOperation($this, $grant, RevocationReasonEnum::Expired);
    $openedAt = DB::table('oauth_pending_revocations')->where('grant_id', $grant->id)->value('created_at');

    $this->travel(299)->seconds();
    expect(PendingRevocationsService::takeOver((string) $operation?->id(), $grant->clientId, $grant->id))->toBeNull()
        ->and(iterator_to_array(PendingRevocationsService::expired()))->toBe([]);

    $this->travel(1)->seconds();
    expect(array_column(iterator_to_array(PendingRevocationsService::expired()), 'id'))->toBe([$operation?->id()]);
    $takenOver = PendingRevocationsService::takeOver((string) $operation?->id(), $grant->clientId, $grant->id);

    expect($takenOver?->reason)->toBe(RevocationReasonEnum::Expired)
        ->and($takenOver?->isNew)->toBeFalse()
        ->and($takenOver?->id())->not->toBe($operation?->id())
        ->and(PendingRevocationsService::isClaimed((string) $operation?->id()))->toBeFalse()
        ->and(PendingRevocationsService::isClaimed((string) $takenOver?->id()))->toBeTrue()
        ->and(DB::table('oauth_pending_revocations')->where('grant_id', $grant->id)->value('created_at'))->toBe($openedAt)
        ->and(iterator_to_array(PendingRevocationsService::expired()))->toBe([]);
});

it('records one entry when a request stopped after its claim and another revokes the grant meanwhile', function (bool $isLeaseOver): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $auditLogger = recordingAuditLogger();
    $grant = pendingGrant($this);
    // The first request stops between its claim and its grant write.
    claimOperation($this, $grant);

    if ($isLeaseOver) {
        $this->travel(301)->seconds();
    }

    // A second request: within the lease it leaves the revoke to the claim; after it, it takes over.
    app(RevokeConnectedAppAction::class)->execute($grant, TestUser::query()->findOrFail($grant->userIdentifier));
    $this->travel(601)->seconds();
    $this->artisan('mcp-oauth:complete-revocations')->assertSuccessful();
    $this->artisan('mcp-oauth:complete-revocations')->expectsOutput('Completed 0 revocations.')->assertSuccessful();

    expect($this->grantStore()->find($grant->id)?->isRevoked)->toBeTrue()
        ->and(array_column($auditLogger->entries, 'event'))->toBe(['oauth_grant_revoked'])
        ->and(DB::table('oauth_pending_revocations')->whereNotNull('grant_id')->exists())->toBeFalse();
    Event::assertDispatchedTimes(McpGrantRevokedEvent::class, 1);
})->with(['within the lease' => false, 'after the lease' => true]);

it('keeps account revocation attribution when a retry takes over the claim', function (bool $hasCommittedGrantWrite): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $auditLogger = recordingAuditLogger();
    $grant = pendingGrant($this);
    $actor = (string) $this->createUser()->getKey();
    $retryingActor = $this->createUser();
    $reason = RevocationReasonEnum::SessionsRevoked;
    $operation = claimOperation($this, $grant, $reason);

    if ($hasCommittedGrantWrite) {
        // The product store committed before the original request stopped.
        $this->grantStore()->revoke($grant->id, $actor, $reason);
    }

    $this->travel(PendingRevocationsService::leaseSeconds() + 1)->seconds();
    $isRevoked = app(RevokeConnectedAppAction::class)->revokeAfterAccountSecurityChange($grant, $reason, actor: $retryingActor);

    expect($isRevoked)->toBeTrue()
        ->and($this->grantStore()->revocations)->toBe([[
            'grantId' => $grant->id,
            'actorIdentifier' => $hasCommittedGrantWrite ? $actor : null,
            'reason' => $reason,
        ]])
        ->and($auditLogger->entries)->toHaveCount(1)
        ->and($auditLogger->entries[0]['causer'])->toBeNull()
        ->and($auditLogger->entries[0]['properties']['operation_id'])->not->toBe($operation?->id())
        ->and(PendingRevocationsService::query()->where('grant_id', $grant->id)->exists())->toBeFalse();
    Event::assertDispatched(McpGrantRevokedEvent::class, static fn (McpGrantRevokedEvent $event): bool => $event->actorIdentifier === null);
})->with(['grant write committed' => true, 'grant write pending' => false]);

it('records nothing for a grant another path revoked or erased after the operation opened', function (?RevocationReasonEnum $otherPath): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $auditLogger = recordingAuditLogger();
    $grant = pendingGrant($this);
    claimOperation($this, $grant);

    if ($otherPath === null) {
        $erasedGrantStore = new HookedGrantStore($this->grantStore());
        $erasedGrantStore->isGrantGone = true;
        app()->instance(GrantStoreContract::class, $erasedGrantStore);
    } else {
        $this->grantStore()->revoke($grant->id, null, $otherPath);
    }

    $this->travel(301)->seconds();
    $this->artisan('mcp-oauth:complete-revocations')->expectsOutput('Completed 0 revocations.')->assertSuccessful();

    expect($auditLogger->entries)->toBe([])
        ->and(DB::table('oauth_pending_revocations')->whereNotNull('grant_id')->exists())->toBeFalse();
    Event::assertNotDispatched(McpGrantRevokedEvent::class);
})->with(['an RFC 7009 revoke' => RevocationReasonEnum::Client, 'an erasure' => null]);

it('never discards an operation while its grant write is in flight, and completes it once after', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $grant = pendingGrant($this);
    $hookedGrantStore = new HookedGrantStore($this->grantStore());
    app()->instance(GrantStoreContract::class, $hookedGrantStore);
    $auditLogger = new FakeAuditLogger;
    $sink = new class($auditLogger) implements AuditLoggerContract
    {
        public bool $isDown = true;

        public function __construct(private readonly FakeAuditLogger $recorded) {}

        public function record(string $event, ?Authenticatable $causer, ?string $grantId, array $properties): void
        {
            if ($this->isDown) {
                throw new RuntimeException('The audit sink is down.');
            }

            $claimId = DB::table('oauth_pending_revocations')->where('grant_id', $grantId)->value('id');
            expect($claimId)->toBeString()
                ->and(Str::isUuid($properties['operation_id']))->toBeTrue()
                ->and($properties['operation_id'])->not->toBe($claimId);

            $this->recorded->record($event, $causer, $grantId, $properties);
        }
    };
    app()->instance(AuditLoggerContract::class, $sink);
    $commandRuns = [];
    // The store has committed the grant; a scheduler run now sees the grant revoked.
    $hookedGrantStore->afterNextRevoke = function () use (&$commandRuns): void {
        $commandRuns[] = $this->artisan('mcp-oauth:complete-revocations')->run();
        $commandRuns[] = DB::table('oauth_pending_revocations')->whereNotNull('grant_id')->count();
    };
    Exceptions::fake();

    expect(fn () => app(RevokeConnectedAppAction::class)->expire($grant))->toThrow(RuntimeException::class, 'The audit sink is down.');
    expect($commandRuns)->toBe([0, 1])
        ->and($auditLogger->entries)->toBe([])
        ->and(DB::table('oauth_pending_revocations')->whereNotNull('grant_id')->count())->toBe(1);

    $sink->isDown = false;
    $this->travel(301)->seconds();
    $this->artisan('mcp-oauth:complete-revocations')->expectsOutput('Completed 1 revocations.')->assertSuccessful();

    expect(array_column($auditLogger->entries, 'event'))->toBe(['oauth_grant_revoked']);
    Event::assertDispatchedTimes(McpGrantRevokedEvent::class, 1);
});

it('completes nothing for a claim that was taken over', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $auditLogger = recordingAuditLogger();
    $grant = pendingGrant($this);
    $staleClaim = claimOperation($this, $grant);
    $this->travel(301)->seconds();
    $this->artisan('mcp-oauth:complete-revocations')->expectsOutput('Completed 1 revocations.')->assertSuccessful();

    // The first request resumes after its lease ran out and another claim completed the revoke.
    expect(app(RevokeConnectedAppAction::class)->complete($staleClaim ?? throw new LogicException))->toBeNull()
        ->and(array_column($auditLogger->entries, 'event'))->toBe(['oauth_grant_revoked']);
    Event::assertDispatchedTimes(McpGrantRevokedEvent::class, 1);
});

it('writes Passport credentials in the same order during erasure and a retry with a retired binding', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    $this->withHeaders(['Accept' => 'application/json'])->post('/oauth/token', $this->codeExchange($client, $code))->assertOk();
    $userId = (string) $user->getKey();
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), $userId);
    claimOperation($this, $grant);
    $this->grantStore()->revoke($grant->id, $userId, RevocationReasonEnum::User);
    $binding = GrantBindingsService::query()->where('grant_id', $grant->id);
    GrantBindingsService::retire(clone $binding, RevocationReasonEnum::User);
    $retiredVersion = (clone $binding)->value('ceiling_version');
    $this->travel(301)->seconds();

    $writes = [];
    DB::listen(static function (QueryExecuted $query) use (&$writes): void {
        if (preg_match('/^(?:update|delete from) .?oauth_(refresh_tokens|access_tokens|auth_codes)\b/', $query->sql, $matches) === 1) {
            $writes[] = $matches[1];
        }
    });

    $this->artisan('mcp-oauth:complete-revocations')->expectsOutput('Completed 1 revocations.')->assertSuccessful();
    expect((clone $binding)->value('ceiling_version'))->toBe($retiredVersion)
        ->and($writes)->toBe(['refresh_tokens', 'access_tokens', 'auth_codes']);

    $writes = [];
    $report = app(McpOAuthEraser::class)->erase($userId, (string) Str::uuid(), McpOAuthEraser::DELETE);

    expect($writes)->toBe(['refresh_tokens', 'access_tokens', 'auth_codes'])
        ->and($report->stores['oauth_access_tokens']['deleted'])->toBe(1)
        ->and($report->stores['oauth_auth_codes']['deleted'])->toBe(1);
});

it('keeps every grant revoked since the oldest open operation through retention', function (): void {
    config(['mcp-oauth.revoked_retention_days' => 90]);
    $grant = pendingGrant($this);
    $this->travel(-100)->days();
    $operation = claimOperation($this, $grant, RevocationReasonEnum::Expired);
    // A store that commits on its own revoked it; the rest of the revoke failed.
    $this->grantStore()->revoke($grant->id, null, RevocationReasonEnum::Expired);
    $this->travelBack();

    $this->artisan('mcp-oauth:prune-revoked')->assertSuccessful();
    expect($this->grantStore()->find($grant->id)?->isRevoked)->toBeTrue();

    $auditLogger = recordingAuditLogger();
    $this->artisan('mcp-oauth:complete-revocations')->expectsOutput('Completed 1 revocations.')->assertSuccessful();
    $this->artisan('mcp-oauth:prune-revoked')->assertSuccessful();

    expect(array_column($auditLogger->entries, 'event'))->toBe(['oauth_grant_revoked'])
        // Recorded under the command's claim, which replaced the stopped request's.
        ->and($auditLogger->entries[0]['properties']['operation_id'] ?? null)->not->toBe($operation?->id())
        ->and($this->grantStore()->find($grant->id))->toBeNull();
});

it('keeps completing the other operations when one fails again, and reports it', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $failing = pendingGrant($this);
    $completing = pendingGrant($this);
    $recorded = new FakeAuditLogger;

    $failure = new class('audit-sink-diagnostic-fixture') extends RuntimeException
    {
        public function __construct(public readonly string $privateDetail)
        {
            parent::__construct($privateDetail, 42, new LogicException($privateDetail));
        }

        /** @return array{detail: string} */
        public function context(): array
        {
            return ['detail' => $this->privateDetail];
        }
    };
    $file = $failure->getFile();
    $line = $failure->getLine();
    $cause = $failure->getPrevious();
    $reports = [];
    app(ExceptionHandler::class)->reportable(static function (OAuthReportException $reported) use (&$reports): void {
        $reports[] = $reported;
    });
    $logged = [];
    Event::listen(MessageLogged::class, static function (MessageLogged $event) use (&$logged): void {
        $logged[] = [$event->message, (new NormalizerFormatter)->normalizeValue($event->context)];
    });

    app()->instance(AuditLoggerContract::class, new class($recorded, $failing->id, $failure) implements AuditLoggerContract
    {
        public function __construct(
            private readonly FakeAuditLogger $recorded,
            private readonly string $failingGrantId,
            private readonly Throwable $failure,
        ) {}

        public function record(string $event, ?Authenticatable $causer, ?string $grantId, array $properties): void
        {
            if ($grantId === $this->failingGrantId) {
                throw $this->failure;
            }

            $this->recorded->record($event, $causer, $grantId, $properties);
        }
    });
    claimOperation($this, $failing, RevocationReasonEnum::Expired);
    claimOperation($this, $completing, RevocationReasonEnum::Expired);
    $this->travel(301)->seconds();

    $this->artisan('mcp-oauth:complete-revocations')
        ->expectsOutput('Completed 1 revocations.')
        ->expectsOutput('1 revocations failed again and stay pending.')
        ->assertFailed();

    expect(array_column($recorded->entries, 'grantId'))->toBe([$completing->id])
        ->and(DB::table('oauth_pending_revocations')->whereNotNull('grant_id')->pluck('grant_id')->all())->toBe([$failing->id]);
    Event::assertDispatchedTimes(McpGrantRevokedEvent::class, 1);
    expect($reports)->toHaveCount(1)
        ->and($reports[0]->getPrevious())->toBe($failure)
        ->and($reports[0]->getFile())->toBe($file)
        ->and($reports[0]->getLine())->toBe($line)
        ->and($reports[0]->getCode())->toBe(42)
        ->and($failure->getPrevious())->toBe($cause)
        ->and($failure->context())->toBe(['detail' => $failure->privateDetail])
        ->and((string) $reports[0])->toBe('MCP OAuth pending revocation failed ('.$failure::class.'). in '.$file.':'.$line)
        ->and(print_r($reports[0], true))->not->toContain($failure->privateDetail)
        ->and(fn () => serialize($reports[0]))->toThrow(LogicException::class, 'An OAuth failure report cannot be serialized.')
        ->and(json_encode($logged, JSON_THROW_ON_ERROR))->toContain('pending revocation failed')->not->toContain($failure->privateDetail);
});

it('records a completed user revoke without a causer when Passport names no user provider it can build', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $auditLogger = recordingAuditLogger();
    config(['passport.guard' => 'web', 'auth.guards.web.provider' => 'missing']);
    $grant = pendingGrant($this);
    claimOperation($this, $grant);
    $this->travel(301)->seconds();

    $this->artisan('mcp-oauth:complete-revocations')->expectsOutput('Completed 1 revocations.')->assertSuccessful();

    expect($auditLogger->entries)->toHaveCount(1)
        ->and($auditLogger->entries[0]['causer'])->toBeNull()
        ->and($auditLogger->entries[0]['properties']['reason'])->toBe('user');
    Event::assertDispatched(McpGrantRevokedEvent::class, static fn (McpGrantRevokedEvent $event): bool => $event->actorIdentifier === hash_hmac('sha256', 'mcp-oauth:access-token-subject:'.($grant->userIdentifier), (string) config('app.key')));
});

it('records nothing when another path revokes the grant between the active read and the write', function (RevocationReasonEnum $otherPath): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $auditLogger = recordingAuditLogger();
    $grant = pendingGrant($this);
    $hookedGrantStore = new HookedGrantStore($this->grantStore());
    // Authorization code reuse or RFC 7009 wins without the Connected apps lock.
    $hookedGrantStore->beforeRevoke = fn (string $grantId): bool => $this->grantStore()->revoke($grantId, null, $otherPath);
    app()->instance(GrantStoreContract::class, $hookedGrantStore);

    app(RevokeConnectedAppAction::class)->execute($grant, TestUser::query()->findOrFail($grant->userIdentifier));

    expect($auditLogger->entries)->toBe([])
        ->and($this->grantStore()->find($grant->id)?->revocationReason)->toBe($otherPath)
        ->and($this->grantStore()->revoke($grant->id, null, RevocationReasonEnum::User))->toBeFalse()
        ->and($this->grantStore()->revoke((string) Str::uuid7(), null, RevocationReasonEnum::User))->toBeFalse()
        ->and(DB::table('oauth_pending_revocations')->whereNotNull('grant_id')->exists())->toBeFalse();
    Event::assertNotDispatched(McpGrantRevokedEvent::class);
})->with(['code reuse' => RevocationReasonEnum::Reuse, 'RFC 7009' => RevocationReasonEnum::Client]);

it('rolls the entry back when an erasure deletes the claim before the completion commits', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $grant = pendingGrant($this);
    $recorded = new FakeAuditLogger;
    // A sink on Passport's connection: its entry commits or rolls back with the revoke.
    app()->instance(AuditLoggerContract::class, new class($recorded) implements AuditLoggerContract
    {
        public function __construct(private readonly FakeAuditLogger $recorded) {}

        public function record(string $event, ?Authenticatable $causer, ?string $grantId, array $properties): void
        {
            Passport::token()->getConnection()->afterCommit(fn () => $this->recorded->record($event, $causer, $grantId, $properties));
        }
    });
    $hookedGrantStore = new HookedGrantStore($this->grantStore());
    $hookedGrantStore->afterNextRevoke = static fn (string $grantId): int => DB::table('oauth_pending_revocations')->where('grant_id', $grantId)->delete();
    app()->instance(GrantStoreContract::class, $hookedGrantStore);

    app(RevokeConnectedAppAction::class)->expire($grant);

    expect($recorded->entries)->toBe([]);
    Event::assertNotDispatched(McpGrantRevokedEvent::class);
});
