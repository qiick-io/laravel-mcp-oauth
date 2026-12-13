<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Str;
use Qiick\McpOAuth\Console\Commands\CompleteRevocationsCommand;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpGrantRevokedEvent;
use Qiick\McpOAuth\Services\PendingRevocationsService;
use Qiick\McpOAuth\Testing\FakeAuditLogger;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;

uses(AuthorizeFlowTestCase::class);

/**
 * The Connected apps operation rows and the client lock rows (PendingRevocationsService), and the
 * command that completes a revoke whose grant a self-committing store kept revoked.
 */
function pendingGrant(AuthorizeFlowTestCase $testCase, bool $isRevoked = false): GrantRecordData
{
    $client = $testCase->createClient();
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), (string) Str::uuid7(), $isRevoked, ['mcp:read'], new DateTimeImmutable, null);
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
    $this->travelTo(now()->subMinutes(10));
    $oldest = PendingRevocationsService::open($grant, RevocationReasonEnum::User);
    $this->travelTo(now()->addMinute());
    $older = PendingRevocationsService::open($grant, RevocationReasonEnum::Expired);
    $this->travelBack();
    $cutoff = now();
    PendingRevocationsService::open($grant, RevocationReasonEnum::User);
    DB::table('oauth_pending_revocations')->insert(['id' => (string) Str::uuid7(), 'client_id' => $grant->clientId, 'grant_id' => $grant->id, 'reason' => 'user', 'created_at' => $cutoff]);

    expect(array_map(static fn (object $operation): array => (array) $operation, PendingRevocationsService::openedBefore($cutoff)))->toBe([
        ['id' => $oldest, 'grant_id' => $grant->id, 'reason' => 'user'],
        ['id' => $older, 'grant_id' => $grant->id, 'reason' => 'expired'],
    ]);
});

it('closes, without an entry, operations whose grant is still active or gone, and leaves recent ones', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $auditLogger = new FakeAuditLogger;
    app()->instance(AuditLoggerContract::class, $auditLogger);
    $active = pendingGrant($this);
    $gone = new GrantRecordData((string) Str::uuid7(), $active->clientId, (string) Str::uuid7(), false, [], null, null);
    $this->travelTo(now()->subSeconds(CompleteRevocationsCommand::MINIMUM_AGE_SECONDS + 1));
    PendingRevocationsService::open($active, RevocationReasonEnum::User);
    PendingRevocationsService::open($gone, RevocationReasonEnum::User);
    $this->travelBack();
    $this->travelTo(now()->subSeconds(CompleteRevocationsCommand::MINIMUM_AGE_SECONDS - 1));
    $recent = PendingRevocationsService::open($active, RevocationReasonEnum::User);
    $this->travelBack();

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
    $this->travelTo(now()->subSeconds(CompleteRevocationsCommand::MINIMUM_AGE_SECONDS + 1));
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
