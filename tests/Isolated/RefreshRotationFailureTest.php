<?php

declare(strict_types=1);

use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Once;
use Laravel\Passport\Client;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpRefreshTokenReusedEvent;
use Qiick\McpOAuth\Exceptions\OAuthDiagnosticException;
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
    Exceptions::fake();
    afterFirstStatement($failingStatement, static fn () => throw new QueryException(
        'testing', 'statement', [], new PDOException('Lock wait timeout exceeded; try restarting transaction'),
    ));

    $this->postJson('/oauth/token', $refresh)
        ->assertStatus(503)
        ->assertJsonPath('error', 'temporarily_unavailable')
        ->assertJsonMissingPath('access_token');
    // The client only learns that it can retry, so the operator has to.
    Exceptions::assertReported(static fn (OAuthDiagnosticException $exception): bool => $exception->getMessage() === 'MCP OAuth token exchange failed (Illuminate\\Database\\QueryException).'
        && $exception->getPrevious() === null);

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

/*
 * Validation can revoke a reused token's family, which must commit, so none of
 * it belongs in the transaction that a refusal rolls back. A client secret
 * checked there would also hold the binding lock for a slow hash.
 */
it('validates the client secret and the refresh token once, before the transaction', function (): void {
    $transactionLevels = ['secret' => [], 'refresh token' => []];
    $hasher = Mockery::mock(Hasher::class);
    $hasher->shouldReceive('check')->andReturnUsing(static function (string $secret) use (&$transactionLevels): bool {
        $transactionLevels['secret'][] = DB::transactionLevel();

        return $secret === 'client-secret';
    });
    app()->instance('hash.driver', $hasher);
    $refresh = refreshRequestOfNewConnection($this);
    DB::table('oauth_clients')->update(['secret' => 'stored-hash']);
    // Passport remembers the client it read for the code exchange.
    Once::flush();
    DB::listen(static function (QueryExecuted $query) use (&$transactionLevels): void {
        if (preg_match('/^select \* from .oauth_refresh_tokens./i', $query->sql) === 1) {
            $transactionLevels['refresh token'][] = $query->connection->transactionLevel();
        }
    });

    $this->postJson('/oauth/token', [...$refresh, 'client_secret' => 'client-secret'])->assertOk();

    expect($transactionLevels)->toBe(['secret' => [0], 'refresh token' => [0]]);
});
