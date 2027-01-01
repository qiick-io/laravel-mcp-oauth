<?php

declare(strict_types=1);

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\QueryException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\AccessTokenAuthenticator;
use Qiick\McpOAuth\Actions\RevokeConnectedAppAction;
use Qiick\McpOAuth\Actions\RevokeUserOAuthGrantsAction;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\AuthorizationDecisionData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpGrantRevokedEvent;
use Qiick\McpOAuth\Exceptions\AccountGrantRevocationException;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\McpOAuthSettingsRoutes;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\PendingRevocationsService;
use Qiick\McpOAuth\Testing\FakeAuditLogger;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\ExtendedGrantStore;
use Qiick\McpOAuth\Tests\Support\HookedGrantStore;
use Qiick\McpOAuth\Tests\Support\TestUser;

uses(AuthorizeFlowTestCase::class);

/**
 * Connected apps: a signed-in user lists the MCP clients
 * they authorised and revokes one. The routes stay up while OAuth is off, so
 * leftover grants can still be revoked.
 */

/**
 * A grant of `$user` for a new client, with an access token and its refresh
 * token bound to it.
 *
 * @return array{grant: GrantRecordData, client: Client, accessTokenId: string}
 */
function connectedApp(AuthorizeFlowTestCase $testCase, TestUser $user, string $clientName = 'Cursor'): array
{
    $client = $testCase->createClient(['https://app.example/callback', 'https://app.example/second']);
    $client->forceFill(['name' => $clientName])->save();
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), (string) $user->getKey(), false, ['mcp:read'], new DateTimeImmutable('2026-11-20T10:00:00Z'), null, ['role' => 'editor']);
    $testCase->grantStore()->seed($grant);
    $accessTokenId = Str::random(80);

    DB::table('oauth_access_tokens')->insert([
        'id' => $accessTokenId, 'user_id' => $user->getKey(), 'client_id' => $client->getKey(), 'scopes' => '["mcp:use"]',
        'revoked' => false, 'expires_at' => now()->addHour(), 'grant_binding_id' => $grant->id, 'created_at' => now(), 'updated_at' => now(),
    ]);
    DB::table('oauth_refresh_tokens')->insert(['id' => Str::random(80), 'access_token_id' => $accessTokenId, 'revoked' => false, 'expires_at' => now()->addDays(30)]);

    return ['grant' => $grant, 'client' => $client, 'accessTokenId' => $accessTokenId];
}

/** @param list<string> $operations */
function traceConnectedAppRevocation(string $clientId, string $accessTokenId, array &$operations): void
{
    DB::listen(static function (QueryExecuted $query) use ($clientId, $accessTokenId, &$operations): void {
        if (str_starts_with($query->sql, 'select') && str_contains($query->sql, 'oauth_client_metadata') && $query->bindings === [$clientId]) {
            $operations[] = 'client lock';
        }

        if (str_starts_with($query->sql, 'update') && str_contains($query->sql, 'oauth_access_tokens')
            && in_array($accessTokenId, $query->bindings, true)) {
            $operations[] = 'disable token';
        }
    });
}

beforeEach(function (): void {
    Route::middleware(['web', 'auth'])->group(static fn () => McpOAuthSettingsRoutes::register());
});

it('lists the signed-in user\'s own active grants, with OAuth off too', function (bool $isOAuthEnabled): void {
    if ($isOAuthEnabled) {
        $this->enableOAuth();
    }

    $user = $this->createUser();
    ['grant' => $grant, 'client' => $client] = connectedApp($this, $user);
    connectedApp($this, $this->createUser(), 'Someone else\'s app');
    ['grant' => $revokedGrant] = connectedApp($this, $user, 'Revoked app');
    $this->grantStore()->revoke($revokedGrant->id, null, RevocationReasonEnum::User);

    $response = $this->actingAs($user)->getJson('/settings/connected-apps')->assertOk();

    expect($response->json('connectedApps'))->toBe([[
        'id' => $grant->id,
        'client' => ['id' => (string) $client->getKey(), 'name' => 'Cursor', 'redirectHosts' => ['app.example']],
        'scopes' => ['mcp:read'],
        'display' => ['role' => 'editor'],
        'authorizedAt' => '2026-11-20T10:00:00+00:00',
        'lastUsedAt' => null,
    ]]);
})->with([
    'OAuth on' => [true],
    'OAuth off' => [false],
]);

it('needs a signed-in user', function (): void {
    $this->getJson('/settings/connected-apps')->assertUnauthorized();
});

it('returns recent revoked grants only when the user requests connection history', function (): void {
    $this->freezeSecond();
    $user = $this->createUser();
    $other = $this->createUser();
    ['grant' => $old] = connectedApp($this, $user);
    ['grant' => $recent] = connectedApp($this, $user);
    ['grant' => $unrelated] = connectedApp($this, $other);
    $this->grantStore()->revoke($old->id, null, RevocationReasonEnum::User);
    $this->travel(1)->seconds();
    $this->grantStore()->revoke($recent->id, null, RevocationReasonEnum::Admin);
    $this->grantStore()->revoke($unrelated->id, null, RevocationReasonEnum::Admin);
    $this->travelTo($this->grantStore()->find($old->id)->revokedAt->modify('+30 days'));
    app()->instance(GrantStoreContract::class, new ExtendedGrantStore($this->grantStore()));

    $this->actingAs($user)->getJson('/settings/connected-apps')->assertOk()->assertJsonMissingPath('revokedApps');
    $this->getJson('/settings/connected-apps?include_revoked=1')->assertOk()
        ->assertJsonCount(1, 'revokedApps')
        ->assertJsonPath('revokedApps.0.id', $recent->id)
        ->assertJsonPath('revokedApps.0.revocationReason', 'admin')
        ->assertJsonPath('revokedApps.0.revokedAt', $this->grantStore()->find($recent->id)?->revokedAt?->format(DATE_ATOM));
});

it('preserves the active-only endpoint when the product has no grant history adapter', function (): void {
    $user = $this->createUser();

    $this->actingAs($user)->getJson('/settings/connected-apps?include_revoked=1')->assertOk()
        ->assertExactJson(['connectedApps' => []]);
});

it('filters mis-scoped, active and out-of-window history returned by a product', function (): void {
    $this->freezeSecond();
    $user = $this->createUser();
    $userIdentifier = (string) $user->getKey();
    $client = $this->createClient();
    $now = now('UTC')->toDateTimeImmutable();
    $record = static fn (string $owner, bool $isRevoked, ?DateTimeImmutable $revokedAt): GrantRecordData => new GrantRecordData(
        (string) Str::uuid7(), (string) $client->getKey(), $owner, $isRevoked, [], null, null, revokedAt: $revokedAt,
    );
    $recent = $record($userIdentifier, true, $now->modify('-30 days +1 second'));
    $justRevoked = $record($userIdentifier, true, $now);
    $adapter = new ExtendedGrantStore($this->grantStore());
    $adapter->history = [$record((string) $this->createUser()->getKey(), true, $now), $recent,
        $record($userIdentifier, false, $now), $record($userIdentifier, true, null),
        $record($userIdentifier, true, $now->modify('-30 days')), $record($userIdentifier, true, $now->modify('+1 second')), $justRevoked];
    app()->instance(GrantStoreContract::class, $adapter);

    $this->actingAs($user)->getJson('/settings/connected-apps?include_revoked=1')->assertOk()
        ->assertJsonCount(2, 'revokedApps')->assertJsonPath('revokedApps.0.id', $recent->id)
        ->assertJsonPath('revokedApps.1.id', $justRevoked->id)->assertJsonPath('revokedApps.1.revocationReason', null);
});

it('disables credentials for a held grant and reports Connected apps revocation as pending', function (): void {
    $user = $this->createUser();
    ['grant' => $grant, 'accessTokenId' => $accessToken] = connectedApp($this, $user);
    $operation = PendingRevocationsService::claim($grant, RevocationReasonEnum::User, static fn (): bool => true);

    $this->actingAs($user)->deleteJson("/settings/connected-apps/{$grant->id}")->assertConflict();
    expect(PendingRevocationsService::isClaimed($operation->id))->toBeTrue()
        ->and($this->grantStore()->find($grant->id)?->isRevoked)->toBeFalse()
        ->and(DB::table('oauth_access_tokens')->where('id', $accessToken)->value('revoked'))->toBeTruthy()
        ->and(DB::table('oauth_refresh_tokens')->where('access_token_id', $accessToken)->value('revoked'))->toBeTruthy();
});

it('blocks an unexchanged code for a grant whose revocation claim is still held', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    $grant = $this->grantStore()->activeFor((string) $client->getKey(), (string) $user->getKey());
    PendingRevocationsService::claim($grant, RevocationReasonEnum::AdminGrant, static fn (): bool => true);

    $this->actingAs($user)->deleteJson("/settings/connected-apps/{$grant->id}")->assertConflict();
    $this->postJson('/oauth/token', $this->codeExchange($client, $code))->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
    $binding = GrantBindingsService::query()->where('grant_id', $grant->id)->sole();
    expect($binding->revoked_at)->not->toBeNull()
        ->and($binding->revocation_reason)->toBe(RevocationReasonEnum::AdminGrant->value);
});

it('continues past incomplete grants during account revocation and reports each outcome', function (bool $hasFailure, bool $hasClaim): void {
    $user = $this->createUser();
    ['grant' => $failing, 'accessTokenId' => $failingToken] = connectedApp($this, $user);
    ['grant' => $held, 'accessTokenId' => $heldToken] = connectedApp($this, $user);
    ['grant' => $remaining, 'accessTokenId' => $remainingToken] = connectedApp($this, $user);
    $store = new ExtendedGrantStore($this->grantStore());
    $failure = new RuntimeException('Product grant write failed.');

    if ($hasFailure) {
        $store->beforeRevoke = static function (string $grantId) use ($failing, $failure): void {
            if ($grantId === $failing->id) {
                throw $failure;
            }
        };
    }

    app()->instance(GrantStoreContract::class, $store);

    if ($hasClaim) {
        PendingRevocationsService::claim($held, RevocationReasonEnum::User, static fn (): bool => true);
    }

    expect(fn () => app(RevokeUserOAuthGrantsAction::class)->execute($user, RevocationReasonEnum::SignedOutEverywhere))
        ->toThrow(function (AccountGrantRevocationException $incomplete) use ($failing, $held, $failure, $hasFailure, $hasClaim): void {
            expect($incomplete->getMessage())->toBe('OAuth account revocation did not complete for every grant.')
                ->and($incomplete->failures)->toBe($hasFailure ? [$failing->id => $failure] : [])
                ->and($incomplete->pendingGrantIds)->toBe($hasClaim ? [$held->id] : []);
        });

    expect($this->grantStore()->find($remaining->id)?->isRevoked)->toBeTrue()
        ->and(DB::table('oauth_access_tokens')->whereIn('id', [$failingToken, $heldToken, $remainingToken])->where('revoked', true)->count())->toBe(3)
        ->and(DB::table('oauth_refresh_tokens')->whereIn('access_token_id', [$failingToken, $heldToken, $remainingToken])->where('revoked', true)->count())->toBe(3);
})->with([
    'failed and held' => [true, true],
    'failed only' => [true, false],
    'held only' => [false, true],
]);

it('checks the grant under the client lock after a completion loses its claim', function (bool $isGrantStillActive): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $user = $this->createUser();
    ['grant' => $grant, 'accessTokenId' => $accessToken] = connectedApp($this, $user);
    $store = new HookedGrantStore($this->grantStore());
    app()->instance(GrantStoreContract::class, $store);
    $store->afterNextRevoke = static function () use ($store, $grant, $isGrantStillActive): void {
        if ($isGrantStillActive) {
            // Model a grant write that rolls back on the same connection as Passport.
            $store->grantStore->seed($grant);
        }

        PendingRevocationsService::query()->where('grant_id', $grant->id)->delete();
    };

    $operations = [];
    traceConnectedAppRevocation($grant->clientId, $accessToken, $operations);

    $isRevoked = app(RevokeConnectedAppAction::class)->execute($grant, $user);

    expect($isRevoked)->toBe(! $isGrantStillActive)
        ->and($operations)->toBe([
            'client lock', // Claim before reading the grant.
            'client lock', 'disable token', // This transaction rolls back when the claim is lost.
            'client lock', ...($isGrantStillActive ? ['disable token'] : []),
        ]);

    if ($isGrantStillActive) {
        expect(DB::table('oauth_access_tokens')->where('id', $accessToken)->value('revoked'))->toBeTruthy();
    }

    Event::assertNotDispatched(McpGrantRevokedEvent::class);
})->with(['grant still active' => true, 'grant already revoked' => false]);

it('revokes all of the subject’s OAuth credentials when a product invalidates account security', function (RevocationReasonEnum $reason): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $user = $this->createUser();
    ['grant' => $first, 'accessTokenId' => $firstAccessToken] = connectedApp($this, $user);
    ['grant' => $second, 'accessTokenId' => $secondAccessToken] = connectedApp($this, $user);
    ['accessTokenId' => $otherAccessToken] = connectedApp($this, $this->createUser());
    $store = new ExtendedGrantStore($this->grantStore());
    $store->connectedApps = [$first];
    app()->instance(GrantStoreContract::class, $store);

    $action = app(RevokeUserOAuthGrantsAction::class);
    $action->execute($user, $reason);
    $action->execute($user, $reason);

    expect($this->grantStore()->find($first->id)?->revocationReason)->toBe($reason)
        ->and($this->grantStore()->find($second->id)?->revocationReason)->toBe($reason)
        ->and(array_column($this->grantStore()->revocations, 'actorIdentifier'))->toBe([null, null])
        ->and(DB::table('oauth_access_tokens')->whereIn('id', [$firstAccessToken, $secondAccessToken])->where('revoked', true)->count())->toBe(2)
        ->and(DB::table('oauth_refresh_tokens')->whereIn('access_token_id', [$firstAccessToken, $secondAccessToken])->where('revoked', true)->count())->toBe(2)
        ->and(DB::table('oauth_access_tokens')->where('id', $otherAccessToken)->value('revoked'))->toBeFalsy();
    Event::assertDispatchedTimes(McpGrantRevokedEvent::class, 2);
})->with(fn (): array => [
    RevocationReasonEnum::SignedOutEverywhere,
    RevocationReasonEnum::TwoFactorReset,
    RevocationReasonEnum::TwoFactorDisabled,
    RevocationReasonEnum::SessionsRevoked,
]);

it('attributes account security revocation to the initiating actor', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $auditLogger = new FakeAuditLogger;
    app()->instance(AuditLoggerContract::class, $auditLogger);
    $user = $this->createUser();
    $actor = $this->createUser();
    ['grant' => $grant] = connectedApp($this, $user);
    $action = app(RevokeUserOAuthGrantsAction::class);

    $action->execute($user, RevocationReasonEnum::SessionsRevoked, actor: $actor);
    $action->execute($user, RevocationReasonEnum::SessionsRevoked, actor: $user);

    expect($this->grantStore()->revocations)->toBe([[
        'grantId' => $grant->id,
        'actorIdentifier' => (string) $actor->getKey(),
        'reason' => RevocationReasonEnum::SessionsRevoked,
    ]])->and(array_column($auditLogger->entries, 'causer'))->toBe([(string) $actor->getKey()]);
    Event::assertDispatchedTimes(McpGrantRevokedEvent::class, 1);
    $actorPseudonym = PassportUserIdentifier::pseudonym((string) $actor->getKey());
    Event::assertDispatched(McpGrantRevokedEvent::class, static fn (McpGrantRevokedEvent $event): bool => $event->actorIdentifier === $actorPseudonym);
});

it('refuses an account store that can only list the currently selected organisation', function (): void {
    $user = $this->createUser();
    ['grant' => $grant] = connectedApp($this, $user);
    app()->instance(GrantStoreContract::class, new HookedGrantStore($this->grantStore()));

    expect(fn () => app(RevokeUserOAuthGrantsAction::class)->execute($user, RevocationReasonEnum::SignedOutEverywhere))
        ->toThrow(LogicException::class, 'Account revocation requires a grant store that reads every organisation.')
        ->and($this->grantStore()->find($grant->id)?->isRevoked)->toBeFalse();
});

it('rejects a per-grant reason for a product account security revocation', function (): void {
    $user = $this->createUser();
    ['grant' => $grant] = connectedApp($this, $user);

    expect(fn () => app(RevokeUserOAuthGrantsAction::class)->execute($user, RevocationReasonEnum::User))
        ->toThrow(InvalidArgumentException::class, 'Use an account security revocation reason.')
        ->and($this->grantStore()->find($grant->id)?->isRevoked)->toBeFalse();
});

it('revokes a grant and every token bound to it, then tells the product', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $user = $this->createUser();
    ['grant' => $grant, 'client' => $client, 'accessTokenId' => $accessTokenId] = connectedApp($this, $user);
    ['accessTokenId' => $otherAccessTokenId] = connectedApp($this, $user, 'Another app');
    $operations = [];
    traceConnectedAppRevocation($grant->clientId, $accessTokenId, $operations);

    $this->actingAs($user)->deleteJson("/settings/connected-apps/{$grant->id}")->assertNoContent();

    expect($operations)->toBe(['client lock', 'client lock', 'disable token'])
        ->and($this->grantStore()->find($grant->id)?->isRevoked)->toBeTrue()
        ->and(GrantBindingsService::query()->where('grant_id', $grant->id)->value('revoked_at'))->not->toBeNull()
        ->and(collect($this->grantStore()->revocations)->firstWhere('grantId', $grant->id))->toBe([
            'grantId' => $grant->id,
            'actorIdentifier' => (string) $user->getKey(),
            'reason' => RevocationReasonEnum::User,
        ])
        ->and(DB::table('oauth_access_tokens')->where('id', $accessTokenId)->value('revoked'))->toBeTruthy()
        ->and(DB::table('oauth_refresh_tokens')->where('access_token_id', $accessTokenId)->value('revoked'))->toBeTruthy()
        ->and(DB::table('oauth_access_tokens')->where('id', $otherAccessTokenId)->value('revoked'))->toBeFalsy();

    Event::assertDispatched(McpGrantRevokedEvent::class, static fn (McpGrantRevokedEvent $event): bool => $event->grantId === $grant->id
        && $event->clientId === (string) $client->getKey()
        && $event->userIdentifier === hash_hmac('sha256', 'mcp-oauth:access-token-subject:'.((string) $user->getKey()), (string) config('app.key'))
        && $event->actorIdentifier === hash_hmac('sha256', 'mcp-oauth:access-token-subject:'.((string) $user->getKey()), (string) config('app.key'))
        && $event->reason === RevocationReasonEnum::User);
});

it('starts consent evidence retention during a connected apps revoke and preserves an existing deadline', function (): void {
    $this->freezeSecond();
    $user = $this->createUser();
    ['grant' => $grant] = connectedApp($this, $user);
    $existingDeadline = now('UTC')->addDays(5);
    $attributes = [
        'client_id' => $grant->clientId,
        'user_identifier' => $grant->userIdentifier,
        'grant_id' => $grant->id,
        'decision' => 'approved',
        'requested_scopes' => ['mcp:use'],
    ];
    $approval = OAuthConsentRecord::query()->create($attributes);
    $existingApproval = OAuthConsentRecord::query()->create([...$attributes, 'retention_until' => $existingDeadline]);

    $this->actingAs($user)->deleteJson("/settings/connected-apps/{$grant->id}")->assertNoContent();

    expect($approval->fresh()?->retention_until?->toIso8601String())->toBe(now('UTC')->addDays(90)->toIso8601String())
        ->and($existingApproval->fresh()?->retention_until?->toIso8601String())->toBe($existingDeadline->toIso8601String());
});

it('answers 404 for a grant that is not the user\'s own active one', function (string $whose): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $user = $this->createUser();
    ['grant' => $grant] = connectedApp($this, $whose === 'another user' ? $this->createUser() : $user);

    if ($whose === 'already revoked') {
        $this->grantStore()->revoke($grant->id, null, RevocationReasonEnum::User);
    }

    $grantId = $whose === 'unknown' ? (string) Str::uuid7() : $grant->id;

    $this->actingAs($user)->deleteJson("/settings/connected-apps/{$grantId}")->assertNotFound();

    Event::assertNotDispatched(McpGrantRevokedEvent::class);
})->with(['another user', 'already revoked', 'unknown']);

it('redirects back after a form or Inertia post', function (): void {
    $user = $this->createUser();
    ['grant' => $grant] = connectedApp($this, $user);

    $this->actingAs($user)->from('/settings/connected-apps-page')
        ->delete("/settings/connected-apps/{$grant->id}")
        ->assertRedirect('/settings/connected-apps-page');
});

it('lists a grant whose client is gone, or that has no dates, so it can still be revoked', function (): void {
    $user = $this->createUser();
    $client = $this->createClient(['https://app.example/callback', 'https://app.example/second', 'https://other.example/callback']);
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), (string) $user->getKey(), false, ['mcp:read'], null, null);
    $orphanGrant = new GrantRecordData((string) Str::uuid7(), (string) Str::uuid7(), (string) $user->getKey(), false, ['mcp:read'], null, null);
    $this->grantStore()->seed($grant);
    $this->grantStore()->seed($orphanGrant);

    $connectedApps = collect($this->actingAs($user)->getJson('/settings/connected-apps')->assertOk()->json('connectedApps'))->keyBy('id');

    expect($connectedApps[$grant->id]['client']['redirectHosts'])->toBe(['app.example', 'other.example'])
        ->and($connectedApps[$grant->id]['authorizedAt'])->toBeNull()
        ->and($connectedApps[$orphanGrant->id]['client'])->toBe(['id' => $orphanGrant->clientId, 'name' => null, 'redirectHosts' => []]);
});

it('revokes the user\'s unexchanged codes for that client too (S76)', function (): void {
    $user = $this->createUser();
    ['grant' => $grant, 'client' => $client] = connectedApp($this, $user);
    $userCode = unexchangedCode($client, (string) $user->getKey(), grantId: $grant->id);
    $otherUserCode = unexchangedCode($client, (string) $this->createUser()->getKey());

    $this->actingAs($user)->deleteJson("/settings/connected-apps/{$grant->id}")->assertNoContent();

    expect(DB::table('oauth_auth_codes')->where('id', $userCode)->value('revoked'))->toBeTruthy()
        ->and(DB::table('oauth_auth_codes')->where('id', $otherUserCode)->value('revoked'))->toBeFalsy();
});

/**
 * An auth code of `$userIdentifier` for `$client`, expiring `$expiresInMinutes`
 * from now (Passport writes the issue time plus the code TTL).
 */
function unexchangedCode(Client $client, string $userIdentifier, int $expiresInMinutes = 5, ?string $grantId = null): string
{
    $codeId = Str::random(80);
    DB::table('oauth_auth_codes')->insert([
        'id' => $codeId, 'user_id' => $userIdentifier, 'client_id' => $client->getKey(), 'scopes' => '["mcp:use"]',
        'revoked' => false, 'expires_at' => now()->addMinutes($expiresInMinutes),
    ]);

    if ($grantId !== null) {
        DB::table('oauth_auth_code_exchanges')->insert([
            'auth_code_id' => $codeId, 'grant_id' => $grantId, 'user_identifier' => $userIdentifier,
            'expires_at' => now()->addMinutes($expiresInMinutes), 'created_at' => now(),
        ]);
    }

    return $codeId;
}

it('leaves the code of a newer consent alone when an older grant is revoked (#49 review)', function (): void {
    $user = $this->createUser();
    ['grant' => $olderGrant, 'client' => $client] = connectedApp($this, $user);
    // The user approved again meanwhile: a newer active grant, and its fresh code.
    $newerGrant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), (string) $user->getKey(), false, ['mcp:read'], new DateTimeImmutable, null);
    $this->grantStore()->seed($newerGrant);
    $newerCode = unexchangedCode($client, (string) $user->getKey(), 10, $newerGrant->id);

    app(RevokeConnectedAppAction::class)->execute($olderGrant, $user);

    expect(DB::table('oauth_auth_codes')->where('id', $newerCode)->value('revoked'))->toBeFalsy();
});

it('leaves a code issued while the revoke runs alone (#49 review)', function (): void {
    $user = $this->createUser();
    ['grant' => $grant, 'client' => $client] = connectedApp($this, $user);
    $olderCode = unexchangedCode($client, (string) $user->getKey(), grantId: $grant->id);
    $hookedGrantStore = new HookedGrantStore($this->grantStore());
    app()->instance(GrantStoreContract::class, $hookedGrantStore);
    $codeIssuedDuringTheRevoke = null;
    // Two seconds into the revoke, a new approval's code lands with the full TTL.
    $hookedGrantStore->beforeRevoke = function () use ($client, $user, &$codeIssuedDuringTheRevoke): void {
        $this->travel(2)->seconds();
        $codeIssuedDuringTheRevoke = unexchangedCode($client, (string) $user->getKey(), 10);
    };

    app(RevokeConnectedAppAction::class)->execute($grant, $user);

    expect(DB::table('oauth_auth_codes')->where('id', $olderCode)->value('revoked'))->toBeTruthy()
        ->and(DB::table('oauth_auth_codes')->where('id', $codeIssuedDuringTheRevoke)->value('revoked'))->toBeFalsy();
});

it('keeps the tokens revoked without announcing a failed grant write', function (): void {
    Event::fake([McpGrantRevokedEvent::class]);
    $user = $this->createUser();
    ['grant' => $grant, 'accessTokenId' => $accessTokenId] = connectedApp($this, $user);
    $hookedGrantStore = new HookedGrantStore($this->grantStore());
    app()->instance(GrantStoreContract::class, $hookedGrantStore);
    // The grant write fails, before Passport revokes its tokens.
    $hookedGrantStore->beforeRevoke = static function (): never {
        throw new RuntimeException('The database went away.');
    };

    $operations = [];
    traceConnectedAppRevocation($grant->clientId, $accessTokenId, $operations);
    expect(fn () => app(RevokeConnectedAppAction::class)->execute($grant, $user))->toThrow(RuntimeException::class);

    expect($operations)->toBe(['client lock', 'client lock', 'client lock', 'disable token'])
        ->and(DB::table('oauth_access_tokens')->where('id', $accessTokenId)->value('revoked'))->toBeTruthy()
        ->and(DB::table('oauth_refresh_tokens')->where('access_token_id', $accessTokenId)->value('revoked'))->toBeTruthy()
        ->and($this->grantStore()->find($grant->id)?->isRevoked)->toBeFalse()
        ->and(GrantBindingsService::query()->where('grant_id', $grant->id)->value('revoked_at'))->toBeNull();
    Event::assertNotDispatched(McpGrantRevokedEvent::class);
});

it('keeps credentials revoked when a beta binding schema rejects retirement', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code, 'user' => $user] = $this->obtainAuthorizationCode($client);
    $tokens = $this->post('/oauth/token', $this->codeExchange($client, $code))->assertOk();
    $authenticator = app(AccessTokenAuthenticator::class);
    $bearer = Request::create('/mcp', server: ['HTTP_AUTHORIZATION' => 'Bearer '.$tokens->json('access_token')]);
    $binding = GrantBindingsService::query()->sole();
    $token = Passport::token()->newQuery()->where('client_id', $client->getKey())->sole();
    $disconnectUrl = '/settings/connected-apps/'.$binding->grant_id;

    $migration = require __DIR__.'/../../database/migrations/2026_12_02_100000_create_oauth_grant_bindings_table.php';
    $migration->down();
    (require __DIR__.'/../Fixtures/schema/beta-oauth-grant-bindings.php')->up();
    DB::table('oauth_grant_bindings')->insert(array_intersect_key((array) $binding, array_flip(Schema::getColumnListing('oauth_grant_bindings'))));
    $betaBinding = GrantBindingsService::query()->sole();

    try {
        $this->artisan('mcp-oauth:check')
            ->expectsOutput('Column [oauth_grant_bindings.schema_version] is missing.')
            ->expectsOutput('Column [oauth_grant_bindings.principal_id] must allow NULL.')
            ->expectsOutput('Column [oauth_grant_bindings.ceiling_principal_id] must allow NULL.')
            ->assertFailed();

        expect($authenticator->authenticate($bearer))->toBeInstanceOf(GrantRecordData::class);
        $this->actingAs($user)->deleteJson($disconnectUrl)->assertServerError();
        expect($authenticator->authenticate($bearer))->toBeInstanceOf(AuthorizationDecisionData::class)
            ->and($token->fresh()?->getAttribute('revoked'))->toBeTrue()
            ->and(Passport::refreshToken()->newQuery()->where('access_token_id', $token->getKey())->where('revoked', true)->exists())->toBeTrue()
            ->and(GrantBindingsService::query()->sole())->toEqual($betaBinding);
    } finally {
        $migration->down();
        $migration->up();
        DB::table('oauth_grant_bindings')->insert((array) $binding);
    }

    $this->artisan('mcp-oauth:check')->expectsOutput('Client organisation trigger: installed')->assertSuccessful();
    expect(GrantBindingsService::query()->sole())->toEqual($binding);
    expect(fn () => DB::table('oauth_client_metadata')->where('client_id', $client->getKey())->update(['organisation_id' => (string) Str::uuid()]))
        ->toThrow(QueryException::class, 'Retire OAuth credentials before changing the client organisation.');

    // The grant was written first and this store commits on its own, so it
    // stayed revoked: the user has nothing left to disconnect.
    expect($this->grantStore()->find($binding->grant_id)?->isRevoked)->toBeTrue();
    $this->actingAs($user)->deleteJson($disconnectUrl)->assertNotFound();
    $this->post('/oauth/token', [
        'grant_type' => 'refresh_token',
        'client_id' => $client->getKey(),
        'refresh_token' => $tokens->json('refresh_token'),
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ])->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
});

it('revokes the product grant before it writes any binding, token, code or audit entry', function (string $how): void {
    $user = $this->createUser();
    ['grant' => $grant, 'client' => $client, 'accessTokenId' => $accessTokenId] = connectedApp($this, $user);
    $code = unexchangedCode($client, (string) $user->getKey(), grantId: $grant->id);
    $auditLogger = new FakeAuditLogger;
    app()->instance(AuditLoggerContract::class, $auditLogger);
    $hookedGrantStore = new HookedGrantStore($this->grantStore());
    $writtenBeforeRevoke = [];
    $hookedGrantStore->beforeRevoke = static function () use (&$writtenBeforeRevoke, $auditLogger): void {
        $writtenBeforeRevoke[] = DB::table('oauth_access_tokens')->where('revoked', true)->exists()
            || DB::table('oauth_refresh_tokens')->where('revoked', true)->exists()
            || DB::table('oauth_auth_codes')->where('revoked', true)->exists()
            || GrantBindingsService::query()->whereNotNull('revoked_at')->exists()
            || $auditLogger->entries !== [];
    };
    app()->instance(GrantStoreContract::class, $hookedGrantStore);

    $how === 'user'
        ? app(RevokeConnectedAppAction::class)->execute($grant, $user)
        : app(RevokeConnectedAppAction::class)->expire($grant);

    expect($writtenBeforeRevoke)->toBe([false])
        ->and(DB::table('oauth_access_tokens')->where('id', $accessTokenId)->value('revoked'))->toBeTruthy()
        ->and(DB::table('oauth_auth_codes')->where('id', $code)->value('revoked'))->toBeTruthy()
        ->and(array_column($auditLogger->entries, 'event'))->toBe(['oauth_grant_revoked']);
})->with(['user', 'expiry']);

it('refuses to revoke a grant that is not the user\'s own', function (): void {
    $this->enableOAuth();
    $owner = TestUser::query()->create(['email_verified_at' => now()]);
    $otherUser = TestUser::query()->create(['email_verified_at' => now()]);
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $this->createClient()->getKey(), (string) $owner->getKey(), false, ['mcp:read'], new DateTimeImmutable('2026-11-20T10:00:00Z'), null, ['role' => 'editor']);
    $this->grantStore()->seed($grant);

    expect(fn () => app(RevokeConnectedAppAction::class)->execute($grant, $otherUser))->toThrow(AuthorizationException::class)
        ->and($this->grantStore()->find($grant->id)?->isRevoked)->toBeFalse()
        ->and(app(RevokeConnectedAppAction::class)->execute($grant, $owner))->toBeTrue()
        ->and($this->grantStore()->find($grant->id)?->isRevoked)->toBeTrue();
});
