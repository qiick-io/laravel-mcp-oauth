<?php

declare(strict_types=1);

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Laravel\Passport\Client;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpRefreshTokenReusedEvent;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;

uses(AuthorizeFlowTestCase::class);

beforeEach(function (): void {
    // Before the authorization server is built: it keeps its dispatcher.
    Event::fake([McpRefreshTokenReusedEvent::class]);
    $this->enableOAuth();
    McpOAuthRoutes::register();
});

/** @return array<string, string> a valid refresh request of a new connection */
function refreshRequestOfNewConnection(AuthorizeFlowTestCase $test): array
{
    /** @var Client $client */
    $client = $test->createClient();
    $authorization = $test->obtainAuthorizationCode($client);
    $tokens = $test->postJson('/oauth/token', $test->codeExchange($client, $authorization['code']))->assertOk();

    return [
        'grant_type' => 'refresh_token',
        'client_id' => (string) $client->getKey(),
        'refresh_token' => (string) $tokens->json('refresh_token'),
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ];
}

/** Runs the callback once, right after the first statement that matches. */
function afterFirstStatement(string $pattern, Closure $callback): void
{
    $hasRun = false;
    DB::listen(static function (QueryExecuted $query) use ($pattern, $callback, &$hasRun): void {
        if (! $hasRun && preg_match($pattern, $query->sql) === 1) {
            $hasRun = true;
            $callback();
        }
    });
}

/*
 * RFC 9700 §4.14.2 rotation is a chain of writes. A lock wait timeout, a
 * deadlock or a killed worker in the middle issues nothing, so the token the
 * client still holds must work: as separate commits, its retry was reuse and
 * revoked the whole grant.
 */
it('lets a client retry a refresh that failed halfway', function (string $failingStatement): void {
    $refresh = refreshRequestOfNewConnection($this);
    afterFirstStatement($failingStatement, static fn () => throw new QueryException(
        'testing', 'statement', [], new PDOException('Lock wait timeout exceeded; try restarting transaction'),
    ));

    $this->postJson('/oauth/token', $refresh)
        ->assertStatus(503)
        ->assertJsonPath('error', 'temporarily_unavailable')
        ->assertJsonMissingPath('access_token');

    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(1)
        ->and(DB::table('oauth_refresh_tokens')->where('revoked', false)->count())->toBe(1);

    $this->postJson('/oauth/token', $refresh)->assertOk()->assertJsonStructure(['access_token', 'refresh_token']);
    Event::assertNotDispatched(McpRefreshTokenReusedEvent::class);

    // The first token is spent now: presenting it again is reuse, as before.
    $this->postJson('/oauth/token', $refresh)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
    Event::assertDispatchedTimes(McpRefreshTokenReusedEvent::class, 1);
    expect(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(0);
})->with([
    'old access token revoked' => '/^update .oauth_access_tokens. set .revoked./i',
    'old refresh token revoked' => '/^update .oauth_refresh_tokens./i',
    'new access token stored' => '/^insert into .oauth_access_tokens./i',
    'new refresh token stored' => '/^insert into .oauth_refresh_tokens./i',
]);

it('commits the family revocation when a parallel refresh won the rotation', function (): void {
    $refresh = refreshRequestOfNewConnection($this);
    // The other request rotates after this one validated the token.
    afterFirstStatement('/^update .oauth_access_tokens. set .revoked./i', static fn () => DB::table('oauth_refresh_tokens')->update(['revoked' => true]));

    $this->postJson('/oauth/token', $refresh)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

    $grant = $this->grantStore()->find((string) DB::table('oauth_grant_bindings')->value('grant_id'));
    expect($grant?->isRevoked)->toBeTrue()
        ->and($grant->revocationReason)->toBe(RevocationReasonEnum::Reuse)
        ->and(DB::table('oauth_access_tokens')->where('revoked', false)->count())->toBe(0)
        ->and(DB::table('oauth_refresh_tokens')->where('revoked', false)->count())->toBe(0)
        ->and(DB::table('oauth_grant_bindings')->whereNull('revoked_at')->count())->toBe(0);
    Event::assertDispatchedTimes(McpRefreshTokenReusedEvent::class, 1);
});
