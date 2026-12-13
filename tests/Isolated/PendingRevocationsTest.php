<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Str;
use Qiick\McpOAuth\Actions\RevokeConnectedAppAction;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpGrantRevokedEvent;
use Qiick\McpOAuth\Services\PendingRevocationsService;
use Qiick\McpOAuth\Testing\FakeAuditLogger;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\TestUser;

uses(AuthorizeFlowTestCase::class);

/**
 * The Connected apps operation rows and the client lock rows (PendingRevocationsService), and the
 * command that completes a revoke whose grant a self-committing store kept revoked.
 */
function pendingGrant(AuthorizeFlowTestCase $testCase, bool $isRevoked = false): GrantRecordData
{
    $client = $testCase->createClient();
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), (string) (fn (): TestUser => $this->createUser())->call($testCase)->getKey(), $isRevoked, ['mcp:read'], new DateTimeImmutable, null);
    $testCase->grantStore()->seed($grant);

    return $grant;
}

it('opens one operation row per revoke and one lock row per client', function (): void {
    $grant = pendingGrant($this);

    $first = PendingRevocationsService::open($grant, RevocationReasonEnum::User);
    $second = PendingRevocationsService::open($grant, RevocationReasonEnum::Expired);

    expect(DB::table('oauth_pending_revocations')->orderBy('reason')->get(['id', 'client_id', 'grant_id', 'user_identifier', 'reason'])->map(static fn (object $row): array => (array) $row)->all())->toEqualCanonicalizing([
        ['id' => $grant->clientId, 'client_id' => $grant->clientId, 'grant_id' => null, 'user_identifier' => null, 'reason' => null],
        ['id' => $second, 'client_id' => $grant->clientId, 'grant_id' => $grant->id, 'user_identifier' => $grant->userIdentifier, 'reason' => 'expired'],
        ['id' => $first, 'client_id' => $grant->clientId, 'grant_id' => $grant->id, 'user_identifier' => $grant->userIdentifier, 'reason' => 'user'],
    ])
        ->and(PendingRevocationsService::isOpen($first))->toBeTrue()
        // The lock row is never an operation, so it is never closed or completed.
        ->and(PendingRevocationsService::isOpen($grant->clientId))->toBeFalse();

    PendingRevocationsService::close($grant->clientId);
    PendingRevocationsService::close($first);

    expect(PendingRevocationsService::isOpen($first))->toBeFalse()
        ->and(PendingRevocationsService::isOpen($second))->toBeTrue()
        ->and(DB::table('oauth_pending_revocations')->where('id', $grant->clientId)->exists())->toBeTrue();
});

it('lists only operations opened before the cutoff, oldest first', function (): void {
    $grant = pendingGrant($this);
    // Whole UTC seconds, as the rows are written: DATETIME columns keep no fraction and no zone.
    $cutoff = Date::now('UTC')->startOfSecond();
    $this->travelTo($cutoff->copy()->subMinutes(10));
    $oldest = PendingRevocationsService::open($grant, RevocationReasonEnum::User);
    $this->travelTo($cutoff->copy()->subMinutes(9));
    $older = PendingRevocationsService::open($grant, RevocationReasonEnum::Expired);
    $this->travelTo($cutoff->copy()->addSecond());
    PendingRevocationsService::open($grant, RevocationReasonEnum::User);
    DB::table('oauth_pending_revocations')->insert(['id' => (string) Str::uuid7(), 'client_id' => $grant->clientId, 'grant_id' => $grant->id, 'reason' => 'user', 'created_at' => $cutoff]);

    expect(array_map(static fn (object $operation): array => (array) $operation, PendingRevocationsService::openedBefore($cutoff)))->toBe([
        ['id' => $oldest, 'grant_id' => $grant->id, 'reason' => 'user'],
        ['id' => $older, 'grant_id' => $grant->id, 'reason' => 'expired'],
    ]);
});

it('closes, without an entry, operations whose grant is still active or gone, and leaves recent ones', function (): void {
    // The command reads the clock: hold it at one whole UTC second.
    $now = Date::now('UTC')->startOfSecond();
    Event::fake([McpGrantRevokedEvent::class]);
    $auditLogger = new FakeAuditLogger;
    app()->instance(AuditLoggerContract::class, $auditLogger);
    $active = pendingGrant($this);
    $gone = new GrantRecordData((string) Str::uuid7(), $active->clientId, $active->userIdentifier, false, [], null, null);
    $this->travelTo($now->copy()->subSeconds(301));
    PendingRevocationsService::open($active, RevocationReasonEnum::User);
    PendingRevocationsService::open($gone, RevocationReasonEnum::User);
    // Exactly the minimum age: still left alone.
    $this->travelTo($now->copy()->subSeconds(300));
    $recent = PendingRevocationsService::open($active, RevocationReasonEnum::User);
    $this->travelTo($now);

    $this->artisan('mcp-oauth:complete-revocations')->expectsOutput('Completed 0 revocations.')->assertSuccessful();

    expect(DB::table('oauth_pending_revocations')->whereNotNull('grant_id')->pluck('id')->all())->toBe([$recent])
        ->and($this->grantStore()->find($active->id)?->isRevoked)->toBeFalse()
        ->and($auditLogger->entries)->toBe([]);
    Event::assertNotDispatched(McpGrantRevokedEvent::class);
});

it('keeps completing the other operations when one fails again, and reports it', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    Exceptions::fake();
    $failing = pendingGrant($this, isRevoked: true);
    $completing = pendingGrant($this, isRevoked: true);
    $recorded = new FakeAuditLogger;
    app()->instance(AuditLoggerContract::class, new class($recorded, $failing->id) implements AuditLoggerContract
    {
        public function __construct(private readonly FakeAuditLogger $recorded, private readonly string $failingGrantId) {}

        public function record(string $event, ?Authenticatable $causer, ?string $grantId, array $properties): void
        {
            if ($grantId === $this->failingGrantId) {
                throw new RuntimeException('The audit sink rejects this entry.');
            }

            $this->recorded->record($event, $causer, $grantId, $properties);
        }
    });
    $this->travelTo(now()->subSeconds(301));
    $failingOperation = PendingRevocationsService::open($failing, RevocationReasonEnum::Expired);
    PendingRevocationsService::open($completing, RevocationReasonEnum::Expired);
    $this->travelBack();

    $this->artisan('mcp-oauth:complete-revocations')
        ->expectsOutput('Completed 1 revocations.')
        ->expectsOutput('1 revocations failed again and stay pending.')
        ->assertFailed();

    expect(array_column($recorded->entries, 'grantId'))->toBe([$completing->id])
        ->and(DB::table('oauth_pending_revocations')->whereNotNull('grant_id')->pluck('id')->all())->toBe([$failingOperation]);
    Event::assertDispatchedTimes(McpGrantRevokedEvent::class, 1);
    Exceptions::assertReported(static fn (RuntimeException $exception): bool => $exception->getMessage() === 'The audit sink rejects this entry.');
});

it('records a completed user revoke without a causer when Passport names no user provider it can build', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $auditLogger = new FakeAuditLogger;
    app()->instance(AuditLoggerContract::class, $auditLogger);
    config(['passport.guard' => 'web', 'auth.guards.web.provider' => 'missing']);
    $grant = pendingGrant($this, isRevoked: true);
    $this->travelTo(now()->subSeconds(301));
    PendingRevocationsService::open($grant, RevocationReasonEnum::User);
    $this->travelBack();

    $this->artisan('mcp-oauth:complete-revocations')->expectsOutput('Completed 1 revocations.')->assertSuccessful();

    expect($auditLogger->entries)->toHaveCount(1)
        ->and($auditLogger->entries[0]['causer'])->toBeNull()
        ->and($auditLogger->entries[0]['properties']['reason'])->toBe('user');
    Event::assertDispatched(McpGrantRevokedEvent::class, static fn (McpGrantRevokedEvent $event): bool => $event->actorIdentifier === $grant->userIdentifier);
});

it('completes an operation once when two completions run it', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $auditLogger = new FakeAuditLogger;
    app()->instance(AuditLoggerContract::class, $auditLogger);
    $grant = pendingGrant($this, isRevoked: true);
    $operationId = PendingRevocationsService::open($grant, RevocationReasonEnum::Expired);
    $revokeConnectedApp = app(RevokeConnectedAppAction::class);

    expect($revokeConnectedApp->complete($operationId, $grant->id, RevocationReasonEnum::Expired))->toBeTrue()
        ->and($revokeConnectedApp->complete($operationId, $grant->id, RevocationReasonEnum::Expired))->toBeFalse()
        ->and(array_column($auditLogger->entries, 'event'))->toBe(['oauth_grant_revoked']);
    Event::assertDispatchedTimes(McpGrantRevokedEvent::class, 1);
});
