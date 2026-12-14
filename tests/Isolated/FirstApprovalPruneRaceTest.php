<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Laravel\Passport\Client;
use Qiick\McpOAuth\Actions\DeleteClientAction;
use Qiick\McpOAuth\Contracts\ConsentProviderContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\ClientInfoData;
use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Data\ConsentOptionsData;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Export\McpOAuthExporter;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\HookedGrantStore;
use Qiick\McpOAuth\Tests\Support\TestUser;
use Symfony\Component\Process\Process;

uses(AuthorizeFlowTestCase::class);

/**
 * A user's first approval racing mcp-oauth:prune-unused-clients (review of
 * #45). Both take the client's metadata row lock: the approval before it
 * writes the grant, the prune before it deletes. Whichever commits first
 * wins, and the other sees it: a pruned client cannot be approved, and an
 * approved one is never pruned.
 */

/**
 * Shows the consent page, runs `$beforeApproval`, then posts the approval.
 */
function approveAfter(AuthorizeFlowTestCase $testCase, Client $client, TestUser $user, Closure $beforeApproval): TestResponse
{
    $consentPage = $testCase->actingAs($user)->get($testCase->authorizeUrl($client), ['X-Inertia' => 'true'])->assertOk();
    $beforeApproval();

    return $testCase->post('/oauth/authorize', [
        'auth_token' => $consentPage->json('props.authToken'),
        'scopes' => ['mcp:read'],
        'role' => 'editor',
        'resources' => ['news'],
    ]);
}

/**
 * The second session: the real prune, in its own process on the same server
 * database.
 */
function pruneInAnotherSession(string $signalFile = '', int $holdSeconds = 0, string $selectionFile = '', string $signalSql = ''): Process
{
    // The standalone worker calls the prune action without booting any HTTP adapters.
    $process = new Process(
        [PHP_BINARY, 'tests/Support/prune-unused-clients.php', $signalFile, (string) $holdSeconds, $selectionFile, $signalSql],
        dirname(__DIR__, 2),
    );
    $process->start();

    return $process;
}

/**
 * Waits until the other session has written `$file`, or fails the test.
 */
function waitForSignal(Process $process, string $file): void
{
    $deadline = microtime(true) + 20;

    while (! is_file($file)) {
        if (microtime(true) > $deadline || ! $process->isRunning()) {
            throw new RuntimeException('The prune never got there: '.$process->getErrorOutput().$process->getOutput());
        }

        usleep(50_000);
    }
}

function isServerDatabase(): bool
{
    return (getenv('DB_CONNECTION') ?: 'sqlite') !== 'sqlite';
}

beforeEach(function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
});

it('refuses an approval whose client was pruned after the consent page was read', function (): void {
    $client = $this->createClient();
    $hookedGrantStore = new HookedGrantStore($this->grantStore());
    app()->instance(GrantStoreContract::class, $hookedGrantStore);
    // The prune commits between the approval's checks and its transaction.
    app()->instance(ConsentProviderContract::class, new class(AuthorizeFlowTestCase::defaultConsentOptions(), (string) $client->getKey()) implements ConsentProviderContract
    {
        public function __construct(private readonly ConsentOptionsData $consentOptions, private readonly string $clientId) {}

        public function options(Request $request, Authenticatable $user, ClientInfoData $client): ConsentOptionsData
        {
            return $this->consentOptions;
        }

        public function validate(Request $request, Authenticatable $user, ConsentDecisionData $decision): void
        {
            app(DeleteClientAction::class)->execute($this->clientId);
        }
    });

    approveAfter($this, $client, $this->createUser(), static fn () => null)->assertForbidden();

    expect($this->grantStore()->replacedDecisions)->toBe([]);
});

it('makes an approval wait for a prune holding the client, then refuses it (two sessions)', function (): void {
    $client = $this->createClient();
    $client->forceFill(['created_at' => now()->subHours(25)])->save();
    $signalFile = sys_get_temp_dir().'/mcp-oauth-prune-race-'.bin2hex(random_bytes(6));
    $prune = null;

    try {
        $response = approveAfter($this, $client, $this->createUser(), static function () use (&$prune, $signalFile): void {
            // Keep the worker alive until it commits. Collecting its Process stops it and rolls back the prune.
            $prune = pruneInAnotherSession($signalFile, 3);
            waitForSignal($prune, $signalFile);
        });
        $prune->wait();
    } finally {
        $prune?->stop(0);
        @unlink($signalFile);
    }

    $response->assertForbidden()->assertHeaderMissing('Location');

    expect($prune->isSuccessful())->toBeTrue($prune->getErrorOutput())
        ->and($prune->getOutput())->toBe('1')
        ->and(Client::query()->whereKey($client->getKey())->exists())->toBeFalse()
        ->and($this->grantStore()->replacedDecisions)->toBe([])
        ->and(DB::table('oauth_auth_codes')->where('client_id', $client->getKey())->exists())->toBeFalse()
        ->and(DB::table('oauth_consent_records')->where('client_id', $client->getKey())->exists())->toBeFalse();
})->skip(fn (): bool => ! isServerDatabase(), 'two sessions need a server database (DB_CONNECTION pgsql, mysql or mariadb)');

it('makes a prune wait for an approval holding the client, then keeps it (two sessions)', function (): void {
    $client = $this->createClient();
    $client->forceFill(['created_at' => now()->subHours(25)])->save();
    $hookedGrantStore = new HookedGrantStore($this->grantStore());
    app()->instance(GrantStoreContract::class, $hookedGrantStore);
    $prune = null;
    $selectionFile = sys_get_temp_dir().'/mcp-oauth-prune-race-'.bin2hex(random_bytes(6));
    // Inside the approval's transaction, holding the client's row: the prune
    // starts and reads the client as unused (first_authorized_at is not
    // committed yet) before the approval may commit, then must wait for it.
    // Waiting for its selection, not for a fixed time, keeps a slow start
    // from letting the approval commit first and the test pass on nothing.
    $hookedGrantStore->beforeNextReplace = static function () use (&$prune, $selectionFile): void {
        $prune = pruneInAnotherSession(selectionFile: $selectionFile);
        waitForSignal($prune, $selectionFile);
        // Time for the prune to reach the row lock and block on it.
        sleep(1);
    };

    approveAfter($this, $client, $this->createUser(), static fn () => null)->assertRedirect();
    $prune->wait();
    @unlink($selectionFile);

    expect($prune->getOutput())->toBe('0')
        ->and(Client::query()->whereKey($client->getKey())->exists())->toBeTrue()
        ->and(OAuthClientMetadata::query()->where('client_id', $client->getKey())->value('first_authorized_at'))->not->toBeNull();
})->skip(fn (): bool => ! isServerDatabase(), 'two sessions need a server database (DB_CONNECTION pgsql, mysql or mariadb)');

it('keeps an orphan\'s metadata when its client is restored while the metadata delete waits for a lock (PostgreSQL)', function (): void {
    $client = $this->createClient();
    $clientId = (string) $client->getKey();
    $clientRow = (array) DB::table('oauth_clients')->where('id', $clientId)->sole();
    DB::table('oauth_clients')->where('id', $clientId)->delete();

    // The restorer holds the metadata row, so the sweep's DELETE has to wait for it.
    DB::beginTransaction();
    DB::table('oauth_client_metadata')->where('client_id', $clientId)->lockForUpdate()->first();
    $prune = pruneInAnotherSession();
    $deadline = microtime(true) + 20;

    // Inside a transaction PostgreSQL caches pg_stat_activity: clear it on each poll.
    while (DB::selectOne('select pg_stat_clear_snapshot()') !== null && DB::table('pg_stat_activity')->where('wait_event_type', 'Lock')->where('query', 'ilike', 'delete from "oauth_client_metadata"%')->doesntExist()) {
        if (microtime(true) > $deadline || ! $prune->isRunning()) {
            DB::rollBack();

            throw new RuntimeException('The metadata delete never waited for the lock: '.$prune->getErrorOutput().$prune->getOutput());
        }

        usleep(50_000);
    }

    // Committed while the DELETE waits, so its statement snapshot misses it.
    DB::table('oauth_clients')->insert($clientRow);
    DB::commit();
    $prune->wait();

    expect($prune->isSuccessful())->toBeTrue($prune->getErrorOutput())
        ->and(DB::table('oauth_clients')->where('id', $clientId)->exists())->toBeTrue()
        ->and(OAuthClientMetadata::query()->where('client_id', $clientId)->exists())->toBeTrue();
})->skip(fn (): bool => getenv('DB_CONNECTION') !== 'pgsql', 'the lock wait is read from pg_stat_activity');

it('still exports and erases a token restored between the sweep\'s last read and its COMMIT (PostgreSQL)', function (): void {
    $client = $this->createClient();
    $clientId = (string) $client->getKey();
    $clientRow = (array) DB::table('oauth_clients')->where('id', $clientId)->sole();
    $user = $this->createUser();
    $userId = (string) $user->getKey();
    DB::table('oauth_clients')->where('id', $clientId)->delete();
    $signalFile = sys_get_temp_dir().'/mcp-oauth-restore-race-'.bin2hex(random_bytes(6));

    // The restore inserts the client and a token, still uncommitted, so the
    // sweep's final FOR SHARE read cannot see or lock them.
    DB::beginTransaction();
    DB::table('oauth_clients')->insert($clientRow);
    DB::table('oauth_access_tokens')->insert(['id' => 'restored-token', 'user_id' => $userId, 'client_id' => $clientId, 'scopes' => '[]', 'revoked' => false, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour()]);
    $prune = pruneInAnotherSession($signalFile, 3, signalSql: 'for share');
    waitForSignal($prune, $signalFile);
    // Committed after that read and before the sweep's COMMIT.
    DB::commit();
    $prune->wait();
    @unlink($signalFile);

    $export = app(McpOAuthExporter::class)->export($userId, (string) Str::uuid());
    $report = app(McpOAuthEraser::class)->erase($userId, (string) Str::uuid(), McpOAuthEraser::DELETE, dryRun: true);

    // The metadata row went with the orphan; the token is the person's all the same.
    expect($prune->isSuccessful())->toBeTrue($prune->getErrorOutput())
        ->and(OAuthClientMetadata::query()->where('client_id', $clientId)->exists())->toBeFalse()
        ->and($export['oauth_access_tokens']['rows'])->toHaveCount(1)
        ->and($export['oauth_access_tokens']['rows'][0]['client_registered'])->toBeFalse()
        ->and($report->stores['oauth_access_tokens']['deleted'])->toBe(1);
})->skip(fn (): bool => getenv('DB_CONNECTION') !== 'pgsql', 'the ordering relies on PostgreSQL READ COMMITTED');
