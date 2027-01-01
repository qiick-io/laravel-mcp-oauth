<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Qiick\McpOAuth\Contracts\AdminGrantOversightContract;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\ConsentStepUpContract;
use Qiick\McpOAuth\Data\AdminGrantFiltersData;
use Qiick\McpOAuth\Data\AdminGrantOverviewData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpGrantRevokedEvent;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\McpOAuthAdminRoutes;
use Qiick\McpOAuth\Services\PendingRevocationsService;
use Qiick\McpOAuth\Testing\FakeAuditLogger;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Symfony\Component\HttpKernel\Exception\HttpException;

uses(AuthorizeFlowTestCase::class);

it('enforces organisation policy, scoped filters, target protection and step-up on admin grant oversight', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $admin = $this->createUser();
    $owner = $this->createUser();
    $organisationId = (string) Str::uuid7();
    $foreignOrganisation = (string) Str::uuid7();
    $client = $this->createClient();
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), (string) $owner->getKey(), false, ['mcp:read'], null, null);
    $this->grantStore()->seed($grant);
    $auditLog = new FakeAuditLogger;
    app()->instance(AuditLoggerContract::class, $auditLog);

    $oversight = new class($organisationId, $grant) implements AdminGrantOversightContract
    {
        public bool $isProtected = true;

        public bool $canManage = true;

        public ?AdminGrantFiltersData $filters = null;

        public function __construct(private string $organisationId, private GrantRecordData $grant) {}

        public function canManageOrganisation(Authenticatable $actor, string $organisationId): bool
        {
            return $this->canManage && $organisationId === $this->organisationId;
        }

        public function forOrganisation(string $organisationId, AdminGrantFiltersData $filters): AdminGrantOverviewData
        {
            $this->filters = $filters;

            $grants = match (true) {
                $filters->page !== 1 => [],
                $filters->status === 'active' => [[
                    'id' => $this->grant->id, 'userId' => $this->grant->userIdentifier, 'clientId' => $this->grant->clientId,
                    'status' => 'active', 'scopes' => ['mcp:read'], 'authorizedAt' => null, 'revokedAt' => null,
                    'revocationReason' => null,
                ]],
                default => [[
                    'id' => (string) Str::uuid7(), 'userId' => (string) Str::uuid7(), 'clientId' => $this->grant->clientId,
                    'status' => 'revoked', 'scopes' => ['mcp:read'], 'authorizedAt' => null, 'revokedAt' => null,
                    'revocationReason' => 'two_factor_reset',
                ]],
            };

            return new AdminGrantOverviewData($grants, 3, active: 2, revoked: 3);
        }

        public function findInOrganisation(string $organisationId, string $grantId): ?GrantRecordData
        {
            return $organisationId === $this->organisationId && $grantId === $this->grant->id ? $this->grant : null;
        }

        public function isProtectedUser(string $userIdentifier): bool
        {
            return $this->isProtected;
        }
    };
    app()->instance(AdminGrantOversightContract::class, $oversight);
    Route::middleware(['web', 'auth'])->group(fn () => McpOAuthAdminRoutes::registerGrantOversight('verified'));
    $url = "/mcp-oauth-organisations/{$organisationId}/grants";
    $mutation = "{$url}/{$grant->id}";
    $userId = (string) Str::uuid7();

    $this->getJson($url)->assertUnauthorized();
    $this->actingAs($admin)->getJson("/mcp-oauth-organisations/{$foreignOrganisation}/grants")->assertForbidden();
    $this->withToken('mcp-token')->getJson($url)->assertForbidden();
    $this->withoutToken()->getJson("{$url}?status=invalid")->assertUnprocessable();
    $this->getJson("{$url}?user=bad&client=bad&page=no")->assertJsonValidationErrors(['user', 'client', 'page']);
    $this->getJson("{$url}?page=0")->assertJsonValidationErrors('page');
    $this->getJson("{$url}?page=1001")->assertJsonValidationErrors('page');
    $this->getJson("{$url}?page=1000")->assertOk()->assertJsonPath('page', 1000);
    $this->getJson($url, ['Authorization' => 'Basic '.base64_encode('preview:password')])->assertOk()
        ->assertJsonPath('grants.0.revocationReason', 'security')->assertJsonPath('page', 1);
    $this->getJson("{$url}?status=&user=&client=&page=")->assertOk()->assertJsonPath('page', 1);
    expect($oversight->filters?->status)->toBeNull()->and($oversight->filters?->user)->toBeNull()
        ->and($oversight->filters?->client)->toBeNull();
    $this->getJson("{$url}?status=active")->assertOk()
        ->assertJsonPath('grants.0.id', $grant->id)->assertJsonPath('grants.0.revocationReason', null);
    $this->getJson("{$url}?status=revoked&user={$userId}&client={$grant->clientId}&page=2")->assertOk()
        ->assertHeader('Cache-Control', 'no-store, private')
        ->assertExactJson(['grants' => [], 'total' => 3, 'page' => 2, 'pageSize' => 50, 'counts' => ['active' => 2, 'revoked' => 3]]);
    expect($oversight->filters?->status)->toBe('revoked')->and($oversight->filters?->user)->toBe($userId)
        ->and($oversight->filters?->client)->toBe($grant->clientId);

    $this->deleteJson($mutation)->assertForbidden();
    $oversight->isProtected = false;
    $this->deleteJson("{$url}/".Str::uuid7())->assertNotFound();
    $this->deleteJson($mutation)->assertForbidden();

    $stepUp = new class($organisationId.'/'.$grant->id) implements ConsentStepUpContract
    {
        public bool $hasFreshConfirmation = false;

        /** @var (Closure(): void)|null */
        public ?Closure $afterConfirmation = null;

        public function __construct(private string $target) {}

        public function ensureConfirmed(Request $request, Authenticatable $user, string $purpose, string $target): void
        {
            if (! $this->hasFreshConfirmation || $purpose !== 'mcp-oauth.admin-revoke' || $target !== $this->target) {
                throw new HttpException(423);
            }

            $this->afterConfirmation?->__invoke();
        }
    };
    app()->instance(ConsentStepUpContract::class, $stepUp);
    $this->deleteJson($mutation)->assertStatus(423);
    expect($this->grantStore()->find($grant->id)?->isRevoked)->toBeFalse();

    $stepUp->hasFreshConfirmation = true;
    $stepUp->afterConfirmation = static function () use ($oversight): void {
        $oversight->isProtected = true;
    };
    $this->deleteJson($mutation)->assertForbidden();
    $oversight->isProtected = false;
    $stepUp->afterConfirmation = static function () use ($oversight): void {
        $oversight->canManage = false;
    };
    $this->deleteJson($mutation)->assertForbidden();
    expect($this->grantStore()->find($grant->id)?->isRevoked)->toBeFalse();
    $oversight->canManage = true;
    $stepUp->afterConfirmation = null;
    $operation = PendingRevocationsService::claim($grant, RevocationReasonEnum::User, static fn (): bool => true);
    $this->deleteJson($mutation)->assertConflict();
    expect(PendingRevocationsService::isClaimed($operation->id()))->toBeTrue();
    PendingRevocationsService::close($operation->id());
    $this->deleteJson($mutation)->assertNoContent();
    expect($this->grantStore()->find($grant->id)?->revocationReason)->toBe(RevocationReasonEnum::AdminGrant)
        ->and($auditLog->entries[0]['causer'])->toBe((string) $admin->getKey())
        ->and($this->grantStore()->revocations)->toBe([
            ['grantId' => $grant->id, 'actorIdentifier' => (string) $admin->getKey(), 'reason' => RevocationReasonEnum::AdminGrant],
        ]);
    Event::assertDispatched(McpGrantRevokedEvent::class, static fn (McpGrantRevokedEvent $event): bool => $event->grantId === $grant->id
        && $event->actorIdentifier === PassportUserIdentifier::pseudonym((string) $admin->getKey())
        && $event->userIdentifier === PassportUserIdentifier::pseudonym((string) $owner->getKey())
        && $event->reason === RevocationReasonEnum::AdminGrant);
});
