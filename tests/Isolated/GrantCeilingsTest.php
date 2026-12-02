<?php

declare(strict_types=1);

use Illuminate\Database\QueryException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\AccessTokenAuthenticator;
use Qiick\McpOAuth\Contracts\GrantCeilingContract;
use Qiick\McpOAuth\Data\AuthorizationDecisionData;
use Qiick\McpOAuth\Data\ConsentOptionData;
use Qiick\McpOAuth\Data\ConsentOptionsData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Export\McpOAuthExporter;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Models\OAuthAuthCodeExchange;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\TestGrantCeiling;
use Qiick\McpOAuth\Tests\Support\TestUser;

pest()->extend(AuthorizeFlowTestCase::class);

/** @param list<string> $organisationIds */
function ceilingConsentOptions(array $organisationIds): ConsentOptionsData
{
    $defaults = AuthorizeFlowTestCase::defaultConsentOptions();

    return new ConsentOptionsData($defaults->scopes, $defaults->roles, $defaults->resources, true, true,
        organisations: array_map(static fn (string $organisationId): ConsentOptionData => new ConsentOptionData($organisationId, $organisationId, grantable: true), $organisationIds));
}

function approveCeilingGrant(AuthorizeFlowTestCase $test, Client $client, TestUser $user, string $organisationId): string
{
    TestGrantCeiling::owner((string) $user->getKey(), $organisationId);
    $page = $test->actingAs($user)->get($test->authorizeUrl($client), ['X-Inertia' => 'true'])->assertOk();
    $approval = $test->post('/oauth/authorize', [
        'auth_token' => $page->json('props.authToken'),
        'scopes' => ['mcp:read'],
        'role' => 'editor',
        'resources' => ['news'],
        'organisation' => $organisationId,
    ])->assertRedirect();
    parse_str((string) parse_url((string) $approval->headers->get('Location'), PHP_URL_QUERY), $redirectParameters);
    app('auth')->forgetGuards();
    $test->flushSession();

    return $redirectParameters['code'];
}

function bearerWithCeiling(string $token): Request
{
    return Request::create('/mcp', server: ['HTTP_AUTHORIZATION' => 'Bearer '.$token]);
}

it('preserves independent tenants and the original ceiling on refresh', function (): void {
    $firstOrganisation = (string) Str::uuid7();
    $secondOrganisation = (string) Str::uuid7();
    $this->enableOAuth(ceilingConsentOptions([$firstOrganisation, $secondOrganisation]));
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $user = $this->createUser();
    $firstCode = approveCeilingGrant($this, $client, $user, $firstOrganisation);
    $secondCode = approveCeilingGrant($this, $client, $user, $secondOrganisation);

    $firstTokens = $this->post('/oauth/token', $this->codeExchange($client, $firstCode))->assertOk();
    $secondTokens = $this->post('/oauth/token', $this->codeExchange($client, $secondCode))->assertOk();
    $authenticator = app(AccessTokenAuthenticator::class);
    $firstGrant = $authenticator->authenticate(bearerWithCeiling($firstTokens->json('access_token')));
    $secondGrant = $authenticator->authenticate(bearerWithCeiling($secondTokens->json('access_token')));
    expect($firstGrant)->toBeInstanceOf(GrantRecordData::class)
        ->and($secondGrant)->toBeInstanceOf(GrantRecordData::class)
        ->and($firstGrant->binding->organisationId)->toBe($firstOrganisation)
        ->and($secondGrant->binding->organisationId)->toBe($secondOrganisation)
        ->and($firstGrant->binding->ceilingPrincipalId)->not->toBe($secondGrant->binding->ceilingPrincipalId);

    approveCeilingGrant($this, $client, $user, $firstOrganisation);
    expect($authenticator->authenticate(bearerWithCeiling($firstTokens->json('access_token'))))->toBeInstanceOf(AuthorizationDecisionData::class);
    expect(GrantBindingsService::query()->where('grant_id', $firstGrant->id)->value('revoked_at'))->not->toBeNull()
        ->and(GrantBindingsService::query()->where('grant_id', $secondGrant->id)->value('revoked_at'))->toBeNull();

    $refreshed = $this->post('/oauth/token', [
        'grant_type' => 'refresh_token',
        'client_id' => $client->getKey(),
        'refresh_token' => $secondTokens->json('refresh_token'),
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ])->assertOk();
    $rotatedGrant = $authenticator->authenticate(bearerWithCeiling($refreshed->json('access_token')));
    expect($rotatedGrant->binding)->toEqual($secondGrant->binding)
        ->and(GrantBindingsService::query()->count())->toBe(3);

    expect(fn () => DB::table('principals')->where('id', $rotatedGrant->binding->ceilingPrincipalId)->delete())
        ->toThrow(QueryException::class);

    $userIdentifier = (string) $user->getKey();
    $userPublicId = (string) Str::uuid7();
    $exporter = app(McpOAuthExporter::class);
    expect($exporter->export($userIdentifier, $userPublicId, organisationId: $firstOrganisation)['oauth_access_tokens']['rows'])->toHaveCount(1)
        ->and($exporter->export($userIdentifier, $userPublicId, organisationId: $secondOrganisation)['oauth_access_tokens']['rows'])->toHaveCount(2);

    app(McpOAuthEraser::class)->erase($userIdentifier, $userPublicId, McpOAuthEraser::DELETE, organisationId: $firstOrganisation);
    expect($exporter->export($userIdentifier, $userPublicId, organisationId: $firstOrganisation)['oauth_access_tokens']['rows'])->toBe([])
        ->and($authenticator->authenticate(bearerWithCeiling($refreshed->json('access_token'))))->toBeInstanceOf(GrantRecordData::class);
});

it('refuses usable bearer and refresh credentials after the owner or the ceiling is retired', function (string $retirement): void {
    $this->travelTo(now()->startOfSecond());
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    $tokens = $this->post('/oauth/token', $this->codeExchange($client, $code))->assertOk();
    $binding = GrantBindingsService::query()->first();

    match ($retirement) {
        'owner' => DB::table('principals')->where('id', $binding->principal_id)->update(['deactivated_at' => now()]),
        'profile' => DB::table('principals')->where('id', $binding->ceiling_principal_id)->update(['deactivated_at' => now()]),
        'profile grant' => DB::table('resource_grants')->where('principal_id', $binding->ceiling_principal_id)->update(['revoked_at' => now()]),
        'future profile grant' => DB::table('resource_grants')->where('principal_id', $binding->ceiling_principal_id)->update(['starts_at' => now()->addSecond()]),
        'expired profile grant' => DB::table('resource_grants')->where('principal_id', $binding->ceiling_principal_id)->update(['expires_at' => now()]),
        'expired profile' => DB::table('principals')->where('id', $binding->ceiling_principal_id)->update(['expires_at' => now()]),
        'retired binding' => GrantBindingsService::query()->update(['revoked_at' => now()]),
        'wrong owner' => DB::table('principals')->where('id', $binding->ceiling_principal_id)->update(['owner_principal_id' => null]),
        'wrong boundary' => DB::table('principals')->where('id', $binding->ceiling_principal_id)->update(['organisation_id' => (string) Str::uuid()]),
        'missing binding' => GrantBindingsService::query()->delete(),
    };

    expect(app(AccessTokenAuthenticator::class)->authenticate(bearerWithCeiling($tokens->json('access_token'))))->toBeInstanceOf(AuthorizationDecisionData::class);
    $this->post('/oauth/token', [
        'grant_type' => 'refresh_token',
        'client_id' => $client->getKey(),
        'refresh_token' => $tokens->json('refresh_token'),
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ])->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
})->with(['owner', 'profile', 'profile grant', 'future profile grant', 'expired profile grant', 'expired profile', 'retired binding', 'wrong owner', 'wrong boundary', 'missing binding']);

it('retains the denial boundary and code attribution after the source rows disappear', function (): void {
    $organisation = (string) Str::uuid7();
    $this->enableOAuth(ceilingConsentOptions([$organisation]));
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $user = $this->createUser();
    $userIdentifier = (string) $user->getKey();
    $userPublicId = (string) Str::uuid7();
    $principalId = TestGrantCeiling::owner($userIdentifier, $organisation);
    approveCeilingGrant($this, $client, $user, $organisation);
    app(GrantCeilingContract::class)->denialOrganisationId = $organisation;

    $page = $this->actingAs($user)->get($this->authorizeUrl($client), ['X-Inertia' => 'true'])->assertOk();
    $this->delete('/oauth/authorize', ['auth_token' => $page->json('props.authToken'), 'organisation' => (string) Str::uuid()])->assertRedirect();
    expect(OAuthConsentRecord::query()->where('decision', 'denied')->value('principal_id'))->toBe($principalId)
        ->and(OAuthConsentRecord::query()->where('decision', 'denied')->value('organisation_id'))->toBe($organisation);

    Passport::authCode()->newQuery()->delete();
    GrantBindingsService::query()->delete();
    DB::table('principals')->where('id', $principalId)->delete();

    $exports = app(McpOAuthExporter::class)->export($userIdentifier, $userPublicId, organisationId: $organisation);
    expect($exports['oauth_auth_code_exchanges']['rows'])->toHaveCount(1)
        ->and($exports['oauth_consent_records']['rows'])->toHaveCount(2);
    app(McpOAuthEraser::class)->erase($userIdentifier, $userPublicId, McpOAuthEraser::DELETE, organisationId: $organisation);
    expect(OAuthAuthCodeExchange::query()->exists())->toBeFalse()
        ->and(OAuthConsentRecord::query()->whereNotNull('principal_id')->exists())->toBeFalse();
});

it('refuses consent for a client owned by a different organisation', function (): void {
    $clientOrganisation = (string) Str::uuid7();
    $anotherOrganisation = (string) Str::uuid7();
    $this->enableOAuth(ceilingConsentOptions([$anotherOrganisation]));
    McpOAuthRoutes::register();
    $client = $this->createClient();
    OAuthClientMetadata::query()->where('client_id', $client->getKey())->update(['organisation_id' => $clientOrganisation]);
    $user = $this->createUser();
    TestGrantCeiling::owner((string) $user->getKey(), $anotherOrganisation);
    $page = $this->actingAs($user)->get($this->authorizeUrl($client), ['X-Inertia' => 'true'])->assertOk();
    $this->post('/oauth/authorize', [
        'auth_token' => $page->json('props.authToken'),
        'scopes' => ['mcp:read'],
        'role' => 'editor',
        'resources' => ['news'],
    ])->assertForbidden();
    expect(GrantBindingsService::query()->exists())->toBeFalse();
});

it('refuses approval without a live owner and a ceiling issued for that owner', function (bool $hasPrincipal): void {
    $organisation = (string) Str::uuid7();
    $this->enableOAuth(ceilingConsentOptions([$organisation]));
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $user = $this->createUser();

    if ($hasPrincipal) {
        TestGrantCeiling::owner((string) $user->getKey(), $organisation);
        app(GrantCeilingContract::class)->ceilingOwnerOverride = TestGrantCeiling::owner((string) $this->createUser()->getKey(), $organisation);
    }

    $page = $this->actingAs($user)->get($this->authorizeUrl($client), ['X-Inertia' => 'true'])->assertOk();
    $this->post('/oauth/authorize', [
        'auth_token' => $page->json('props.authToken'),
        'scopes' => ['mcp:read'],
        'role' => 'editor',
        'resources' => ['news'],
    ])->assertForbidden();
    expect(GrantBindingsService::query()->exists())->toBeFalse()
        ->and(OAuthConsentRecord::query()->exists())->toBeFalse()
        ->and(DB::table('resource_grants')->exists())->toBeFalse();
})->with(['missing tenant principal' => false, 'ceiling from another subject' => true]);

it('prunes retired or expired credential bindings at the retention deadline', function (): void {
    $this->enableOAuth();
    $expiredClient = $this->createClient();
    $retiredClient = $this->createClient();
    $retainedClient = $this->createClient();
    $user = $this->createUser();

    foreach ([$expiredClient, $retiredClient, $retainedClient] as $client) {
        $this->grantStore()->seed(new GrantRecordData(
            (string) Str::uuid7(), (string) $client->getKey(), (string) $user->getKey(), false, ['mcp:use'], null, null,
        ));
    }

    GrantBindingsService::query()->where('client_id', $expiredClient->getKey())->update(['expires_at' => now('UTC')->subDays(91)]);
    GrantBindingsService::query()->where('client_id', $retiredClient->getKey())->update(['revoked_at' => now('UTC')->subDays(91)]);
    GrantBindingsService::query()->where('client_id', $retainedClient->getKey())->update(['revoked_at' => now('UTC')->subDays(89)]);

    $this->artisan('mcp-oauth:prune-revoked', ['--dry-run' => true])->expectsOutput('Would purge 2 grant bindings.')->assertSuccessful();
    expect(GrantBindingsService::query()->count())->toBe(3);
    $this->artisan('mcp-oauth:prune-revoked')->expectsOutput('Purged 2 grant bindings.')->assertSuccessful();
    expect(GrantBindingsService::query()->pluck('client_id')->all())->toBe([$retainedClient->getKey()]);
});

it('matches only the original client, Passport owner and lowercase live ceiling ID', function (): void {
    $client = $this->createClient();
    $user = $this->createUser();
    $userIdentifier = (string) $user->getKey();
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), $userIdentifier, false, ['mcp:use'], null, null);
    $this->grantStore()->seed($grant);
    $bindings = app(GrantBindingsService::class);
    $binding = $bindings->activeFor($grant);
    expect($binding)->not->toBeNull()
        ->and($bindings->principalId($userIdentifier.' ', null))->toBeNull()
        ->and($bindings->principalId('-'.$userIdentifier, null))->toBeNull()
        ->and($bindings->activeFor(new GrantRecordData($grant->id, (string) Str::uuid7(), $userIdentifier, false, ['mcp:use'], null, null)))->toBeNull()
        ->and($bindings->activeFor(new GrantRecordData($grant->id, $grant->clientId, (string) $this->createUser()->getKey(), false, ['mcp:use'], null, null)))->toBeNull();

    DB::enableQueryLog();

    try {
        expect($bindings->hasLiveCeiling('invalid-id', $binding->principalId, null))->toBeFalse()
            ->and($bindings->hasLiveCeiling(strtoupper($binding->ceilingPrincipalId), $binding->principalId, null))->toBeFalse()
            ->and(DB::getQueryLog())->toBe([]);
    } finally {
        DB::disableQueryLog();
        DB::flushQueryLog();
    }
});
