<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Builder as EloquentBuilder;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Laravel\Passport\Token;
use Qiick\McpOAuth\Actions\DeleteClientAction;
use Qiick\McpOAuth\Actions\RevokeGrantTokensAction;
use Qiick\McpOAuth\Bridge\ResourceAccessTokenRepository;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Data\PendingRevocationData;
use Qiick\McpOAuth\Data\TokenResourceSelectionData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Internal\KeysetPages;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\RedirectUriGuard;
use Qiick\McpOAuth\Services\ConnectedAppsService;
use Qiick\McpOAuth\Services\PendingRevocationsService;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\TestUser;

uses(AuthorizeFlowTestCase::class);

/*
 * Fleet rule: a read of a collection that grows with user data is paged. With
 * a page of one id, every set below spans several pages and must still be
 * handled whole, while no statement reads more than one id.
 */

/** Seeds an access token with its refresh token, as Passport stores them. */
function boundedToken(string $clientId, string $bindingKey, string $audience = AuthorizeFlowTestCase::RESOURCE, ?string $accessTokenId = null): string
{
    $accessTokenId ??= Str::random(80);
    DB::table('oauth_access_tokens')->insert([
        'id' => $accessTokenId, 'user_id' => 7, 'client_id' => $clientId, 'name' => null, 'scopes' => '["mcp:use"]', 'revoked' => false,
        'grant_binding_id' => $bindingKey, 'audience' => $audience, 'created_at' => now(), 'updated_at' => now(), 'expires_at' => now()->addHour(),
    ]);
    DB::table('oauth_refresh_tokens')->insert(['id' => Str::random(80), 'access_token_id' => $accessTokenId, 'revoked' => false, 'expires_at' => now()->addDay()]);

    return $accessTokenId;
}

function boundedPendingGrant(AuthorizeFlowTestCase $testCase): GrantRecordData
{
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $testCase->createClient()->getKey(), '7', false, ['mcp:use'], new DateTimeImmutable, null);
    $testCase->grantStore()->seed($grant);

    return $grant;
}

/** Claims the grant's operation as a request does, and stops there. */
function boundedClaim(GrantRecordData $grant): ?PendingRevocationData
{
    PendingRevocationsService::ensureClientLock($grant->clientId);

    return Passport::token()->getConnection()->transaction(static function () use ($grant): ?PendingRevocationData {
        PendingRevocationsService::lockClient($grant->clientId);

        return PendingRevocationsService::claim($grant, RevocationReasonEnum::User, static fn (): bool => true);
    });
}

/** How many statements select from the table itself. */
function countedSelects(string $table, Closure $run): int
{
    $count = 0;
    DB::listen(static function (QueryExecuted $query) use ($table, &$count): void {
        $count += preg_match('/^select [a-z_*.]+ from '.preg_quote($table, '/').' where/', str_replace(['`', '"'], '', strtolower($query->sql)));
    });
    $run();

    return $count;
}

/**
 * The token statements a run makes, in order: `read` for a read of access token
 * ids, else the written table and how many ids the statement binds.
 *
 * @return list<string>
 */
function tokenStatements(Closure $run): array
{
    $statements = [];
    DB::listen(static function (QueryExecuted $query) use (&$statements): void {
        $sql = str_replace(['`', '"'], '', strtolower($query->sql));

        if (str_starts_with($sql, 'select id from oauth_access_tokens where')) {
            $statements[] = str_contains($sql, ' limit ') ? 'paged read' : 'read';
        } elseif (preg_match('/^(update|delete from) (oauth_refresh_tokens|oauth_access_tokens) /', $sql, $match) === 1) {
            $statements[] = $match[2].' x'.count($query->bindings);
        }
    });
    $run();

    return $statements;
}

/** A Passport token model whose scope sorts newest first, as a product's might. */
final class NewestFirstToken extends Token
{
    protected static function booted(): void
    {
        self::addGlobalScope('newest-first', static fn (EloquentBuilder $tokens) => $tokens->orderByDesc('created_at'));
    }
}

it('revokes every token of a grant from one id read, every refresh token before any access token', function (): void {
    $client = $this->createClient();
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), '7', false, ['mcp:use'], new DateTimeImmutable, null);
    $grantTokenIds = [boundedToken($grant->clientId, $grant->id), boundedToken($grant->clientId, $grant->id), boundedToken($grant->clientId, $grant->id)];
    $otherTokenId = boundedToken($grant->clientId, (string) Str::uuid7());
    // Newer tokens first, whatever their id: a scope sort must not make a page skip one.
    DB::table('oauth_access_tokens')->where('id', $grantTokenIds[0])->update(['created_at' => now()->addMinute()]);
    Passport::useTokenModel(NewestFirstToken::class);
    app()->instance(KeysetPages::class, new KeysetPages(1));

    try {
        $statements = tokenStatements(static fn () => app(RevokeGrantTokensAction::class)->revokePassportCredentials($grant));
    } finally {
        Passport::useTokenModel(Token::class);
    }

    // The revoked flag is one binding of each update, and Eloquent adds updated_at to the access token's.
    expect($statements)->toBe(['read', ...array_fill(0, 3, 'oauth_refresh_tokens x2'), ...array_fill(0, 3, 'oauth_access_tokens x3')])
        ->and(DB::table('oauth_access_tokens')->whereIn('id', $grantTokenIds)->where('revoked', true)->count())->toBe(3)
        ->and(DB::table('oauth_refresh_tokens')->whereIn('access_token_id', $grantTokenIds)->where('revoked', true)->count())->toBe(3)
        ->and(DB::table('oauth_access_tokens')->where('id', $otherTokenId)->value('revoked'))->toBeFalsy()
        ->and(DB::table('oauth_refresh_tokens')->where('access_token_id', $otherTokenId)->value('revoked'))->toBeFalsy();
});

it('deletes every token of a deleted client from one id read, every refresh token before any access token', function (): void {
    $client = $this->createClient();
    $clientId = (string) $client->getKey();
    $bindingKey = (string) Str::uuid7();
    $clientTokenIds = [boundedToken($clientId, $bindingKey), boundedToken($clientId, $bindingKey), boundedToken($clientId, (string) Str::uuid7())];
    $otherTokenId = boundedToken((string) $this->createClient()->getKey(), $bindingKey);
    app()->instance(KeysetPages::class, new KeysetPages(1));

    $statements = tokenStatements(static fn () => app(DeleteClientAction::class)->execute($clientId));

    expect($statements)->toBe(['read', ...array_fill(0, 3, 'oauth_refresh_tokens x1'), ...array_fill(0, 3, 'oauth_access_tokens x1')])
        ->and(DB::table('oauth_access_tokens')->whereIn('id', $clientTokenIds)->exists())->toBeFalse()
        ->and(DB::table('oauth_refresh_tokens')->whereIn('access_token_id', $clientTokenIds)->exists())->toBeFalse()
        ->and(DB::table('oauth_access_tokens')->pluck('id')->all())->toBe([$otherTokenId])
        ->and(DB::table('oauth_refresh_tokens')->where('access_token_id', $otherTokenId)->exists())->toBeTrue();
});

it('pages a scoped query by its own key, whatever sort the scope adds', function (): void {
    $clientId = (string) $this->createClient()->getKey();

    // Stored in descending id order, and the newest has the highest id: a cursor under the scope's
    // sort, or under no sort at all, would stop after it.
    foreach (['c', 'b', 'a'] as $letter) {
        // Full length: PostgreSQL pads Passport's char(80) id.
        boundedToken($clientId, (string) Str::uuid7(), accessTokenId: str_repeat($letter, 80));
    }

    DB::table('oauth_access_tokens')->where('id', str_repeat('c', 80))->update(['created_at' => now()->addMinute()]);
    $pages = [];

    (new KeysetPages(2))->each(NewestFirstToken::query()->where('client_id', $clientId)->toBase(), 'id', static function (array $ids) use (&$pages): void {
        $pages[] = $ids;
    });

    // Pages of two: each page resumes after the last key of the one before.
    expect($pages)->toBe([[str_repeat('a', 80), str_repeat('b', 80)], [str_repeat('c', 80)]]);
});

it('revokes every token of a grant for the selected resource, a page at a time', function (): void {
    $client = $this->createClient();
    $grantId = (string) Str::uuid7();
    $resourceTokenIds = [boundedToken((string) $client->getKey(), $grantId), boundedToken((string) $client->getKey(), $grantId), boundedToken((string) $client->getKey(), $grantId)];
    $otherResourceTokenId = boundedToken((string) $client->getKey(), $grantId, 'https://companion.example.test');
    request()->attributes->set(TokenResourceSelectionData::REQUEST_ATTRIBUTE, new TokenResourceSelectionData(AuthorizeFlowTestCase::RESOURCE, 'mcp:use', $grantId));
    app()->instance(KeysetPages::class, new KeysetPages(1));

    app(ResourceAccessTokenRepository::class)->revokeAccessToken($resourceTokenIds[1]);

    expect(DB::table('oauth_access_tokens')->whereIn('id', $resourceTokenIds)->where('revoked', true)->count())->toBe(3)
        ->and(DB::table('oauth_access_tokens')->where('id', $otherResourceTokenId)->value('revoked'))->toBeFalsy();
});

it('hands every expired revocation to completion once, a page at a time, oldest first', function (): void {
    $this->freezeSecond();
    $grants = [boundedPendingGrant($this), boundedPendingGrant($this), boundedPendingGrant($this)];
    $operationIds = [];

    foreach ($grants as $grant) {
        $operationIds[] = boundedClaim($grant)?->id();
    }

    $this->travel(PendingRevocationsService::leaseSeconds())->seconds();
    app()->instance(KeysetPages::class, new KeysetPages(1));
    $handedIds = [];

    foreach (PendingRevocationsService::expired() as $operation) {
        $handedIds[] = $operation->id;
        // Taken over mid-iteration: its id changes and its lease runs again, so it never comes back.
        PendingRevocationsService::takeOver($operation->id, $operation->client_id, $operation->grant_id);
    }

    sort($operationIds);

    // Opened in the same second, so the id orders them.
    expect($handedIds)->toBe($operationIds)
        ->and(iterator_to_array(PendingRevocationsService::expired()))->toBe([]);
});

it('names every pending revocation among more asked grants than one page', function (): void {
    $pendingGrants = [boundedPendingGrant($this), boundedPendingGrant($this), boundedPendingGrant($this)];
    $activeGrant = boundedPendingGrant($this);

    foreach ($pendingGrants as $grant) {
        boundedClaim($grant);
    }

    app()->instance(KeysetPages::class, new KeysetPages(2));
    $pendingGrantIds = array_map(static fn (GrantRecordData $grant): string => $grant->id, $pendingGrants);
    $pendingGrantIdsNamed = [];

    // Four asked ids in pages of two: two statements, each binding one page.
    $lookups = countedSelects('oauth_pending_revocations', static function () use ($pendingGrantIds, $activeGrant, &$pendingGrantIdsNamed): void {
        $pendingGrantIdsNamed = app(ConnectedAppsService::class)->pendingRevocationsOf([...$pendingGrantIds, $activeGrant->id]);
    });

    expect($pendingGrantIdsNamed)->toEqualCanonicalizing($pendingGrantIds)
        ->and($lookups)->toBe(2);
});

it('names a pending revocation once when its grant is asked for on several pages, in any spelling', function (): void {
    $pendingGrant = boundedPendingGrant($this);
    $activeGrant = boundedPendingGrant($this);
    boundedClaim($pendingGrant);
    app()->instance(KeysetPages::class, new KeysetPages(1));

    // PostgreSQL's uuid type, and MySQL's case-insensitive collation, match the upper-case spelling too.
    $asked = [$pendingGrant->id, $activeGrant->id, strtoupper($pendingGrant->id), $pendingGrant->id];

    expect(app(ConnectedAppsService::class)->pendingRevocationsOf($asked))->toBe([$pendingGrant->id]);
});

it('names the client of every connected app when the clients span several pages', function (): void {
    $user = (fn (): TestUser => $this->createUser())->call($this);
    $clients = [$this->createClient(), $this->createClient(), $this->createClient()];

    foreach ($clients as $client) {
        $this->grantStore()->seed(new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), (string) $user->getKey(), false, ['mcp:use'], new DateTimeImmutable, null));
    }

    app()->instance(KeysetPages::class, new KeysetPages(2));
    $connectedApps = [];

    // Three clients in pages of two: two statements.
    $lookups = countedSelects('oauth_clients', static function () use ($user, &$connectedApps): void {
        $connectedApps = app(ConnectedAppsService::class)->forUser($user);
    });

    expect($lookups)->toBe(2)
        ->and(array_map(static fn (array $app): array => $app['client'], $connectedApps))
        ->toEqualCanonicalizing(array_map(static fn (Client $client): array => ['id' => (string) $client->getKey(), 'name' => $client->name, 'redirectHosts' => ['app.example']], $clients));
});

it('reads a thousand rows per page unless a test binds a smaller page', function (): void {
    expect(app(KeysetPages::class)->rowsPerPage)->toBe(1000);
});

it('blocks a host whose block sits on the last page of the catalog', function (): void {
    foreach (['first.example', 'second.example', 'third.example'] as $host) {
        OAuthBlockedRedirectHost::query()->create(['host' => $host]);
    }

    app()->instance(KeysetPages::class, new KeysetPages(1));
    $guard = new RedirectUriGuard;

    expect($guard->isHostBlocked('third.example'))->toBeTrue()
        ->and($guard->isHostBlocked('app.third.example'))->toBeTrue()
        ->and($guard->isHostBlocked('first.example'))->toBeTrue()
        ->and($guard->isHostBlocked('fourth.example'))->toBeFalse();
});
