<?php

declare(strict_types=1);

use Illuminate\Database\QueryException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Laravel\Passport\Bridge\Client as PassportClient;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Laravel\Passport\RefreshToken;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use Qiick\McpOAuth\AccessTokenAuthenticator;
use Qiick\McpOAuth\Actions\RetireGrantBindingAction;
use Qiick\McpOAuth\Bridge\OneShotAuthCodeRepository;
use Qiick\McpOAuth\Contracts\GrantCeilingContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\AuthorizationDecisionData;
use Qiick\McpOAuth\Data\ConsentOptionData;
use Qiick\McpOAuth\Data\ConsentOptionsData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Export\McpOAuthExporter;
use Qiick\McpOAuth\Internal\ConsumedAuthCodeGrant;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Models\OAuthAuthCodeExchange;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\HookedGrantStore;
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

it('hands the verified grant to Passport only once in the request', function (): void {
    $handoff = app(ConsumedAuthCodeGrant::class);
    $grantId = (string) Str::uuid7();
    expect($handoff->take())->toBeNull();
    $handoff->record($grantId);
    expect($handoff->take())->toBe($grantId)->and($handoff->take())->toBeNull();
});

function passportCodeFor(string $clientId, string $userIdentifier): AuthCodeEntityInterface
{
    $code = app(OneShotAuthCodeRepository::class)->getNewAuthCode();
    $code->setIdentifier(Str::random(80));
    $code->setClient(new PassportClient($clientId));
    $code->setUserIdentifier($userIdentifier);
    $code->setExpiryDateTime(now()->addMinute()->toDateTimeImmutable());

    return $code;
}

it('preserves Passport code issuance outside the MCP consent flow', function (): void {
    $this->enableOAuth();
    $repository = app(OneShotAuthCodeRepository::class);
    $code = passportCodeFor((string) Str::uuid7(), (string) $this->createUser()->getKey());
    $repository->persistNewAuthCode($code);

    expect(Passport::authCode()->newQuery()->whereKey($code->getIdentifier())->exists())->toBeTrue()
        ->and(OAuthAuthCodeExchange::query()->exists())->toBeFalse()
        ->and($repository->isAuthCodeRevoked(Str::random(80)))->toBeTrue();
});

it('checks the approved grant client and owner before persisting a Passport code', function (bool $hasWrongOwner): void {
    $this->enableOAuth();
    $client = $this->createClient();
    $user = $this->createUser();
    $grant = new GrantRecordData((string) Str::uuid7(), (string) $client->getKey(), (string) $user->getKey(), false, [], null, null);
    request()->attributes->set(GrantRecordData::APPROVED_GRANT_ATTRIBUTE, $grant);
    $code = passportCodeFor(
        $hasWrongOwner ? $grant->clientId : (string) Str::uuid7(),
        $hasWrongOwner ? (string) $this->createUser()->getKey() : $grant->userIdentifier,
    );

    expect(fn () => app(OneShotAuthCodeRepository::class)->persistNewAuthCode($code))
        ->toThrow(LogicException::class, 'The authorization code does not belong to the approved grant.')
        ->and(Passport::authCode()->newQuery()->exists())->toBeFalse();
})->with(['wrong owner' => true, 'wrong client' => false]);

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
    expect(GrantBindingsService::query()->where('grant_id', $firstGrant->id)->value('expires_at'))->toBeNull();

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
    expect($exporter->export($userIdentifier, $userPublicId, organisationId: strtoupper($firstOrganisation))['oauth_access_tokens']['rows'])->toHaveCount(1)
        ->and($exporter->export($userIdentifier, $userPublicId, organisationId: $secondOrganisation)['oauth_access_tokens']['rows'])->toHaveCount(2);

    app(McpOAuthEraser::class)->erase($userIdentifier, $userPublicId, McpOAuthEraser::DELETE, organisationId: strtoupper($firstOrganisation));
    expect($exporter->export($userIdentifier, $userPublicId, organisationId: $firstOrganisation)['oauth_access_tokens']['rows'])->toBe([])
        ->and($authenticator->authenticate(bearerWithCeiling($refreshed->json('access_token'))))->toBeInstanceOf(GrantRecordData::class);
});

it('requires the current client organisation for bearer authentication and refresh', function (): void {
    $previousOrganisation = (string) Str::uuid7();
    $currentOrganisation = (string) Str::uuid7();
    $this->enableOAuth(ceilingConsentOptions([$previousOrganisation, $currentOrganisation]));
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $this->createClient(); // A second global client cannot satisfy the tenant check.
    $metadata = OAuthClientMetadata::query()->where('client_id', $client->getKey())->sole();
    $metadata->update(['organisation_id' => $previousOrganisation]);
    $user = $this->createUser();
    $code = approveCeilingGrant($this, $client, $user, $previousOrganisation);
    $tokens = $this->post('/oauth/token', $this->codeExchange($client, $code))->assertOk();
    $authenticator = app(AccessTokenAuthenticator::class);
    $bearer = bearerWithCeiling($tokens->json('access_token'));
    expect($authenticator->authenticate($bearer))->toBeInstanceOf(GrantRecordData::class);

    $metadata->update(['organisation_id' => $currentOrganisation]);

    expect($authenticator->authenticate($bearer))->toBeInstanceOf(AuthorizationDecisionData::class);
    $this->post('/oauth/token', [
        'grant_type' => 'refresh_token',
        'client_id' => $client->getKey(),
        'refresh_token' => $tokens->json('refresh_token'),
        'resource' => AuthorizeFlowTestCase::RESOURCE,
    ])->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
    $currentCode = approveCeilingGrant($this, $client, $user, $currentOrganisation);
    $currentTokens = $this->post('/oauth/token', $this->codeExchange($client, $currentCode))->assertOk();
    $currentGrant = $authenticator->authenticate(bearerWithCeiling($currentTokens->json('access_token')));
    expect($currentGrant)->toBeInstanceOf(GrantRecordData::class)
        ->and($currentGrant->binding->organisationId)->toBe($currentOrganisation);
});

it('requires the current client organisation when exchanging an authorization code', function (): void {
    $approvedOrganisation = (string) Str::uuid7();
    $this->enableOAuth(ceilingConsentOptions([$approvedOrganisation]));
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $code = approveCeilingGrant($this, $client, $this->createUser(), $approvedOrganisation);

    OAuthClientMetadata::query()->where('client_id', $client->getKey())->update(['organisation_id' => (string) Str::uuid7()]);

    $this->post('/oauth/token', $this->codeExchange($client, $code))
        ->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
    expect(Passport::token()->newQuery()->exists())->toBeFalse();
});

it('retires the prior witness on re-consent when the product has already removed its grant', function (): void {
    $organisation = (string) Str::uuid7();
    $this->enableOAuth(ceilingConsentOptions([$organisation]));
    $store = new HookedGrantStore($this->grantStore());
    app()->instance(GrantStoreContract::class, $store);
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $user = $this->createUser();
    approveCeilingGrant($this, $client, $user, $organisation);
    $previousGrantId = GrantBindingsService::query()->sole()->grant_id;

    $store->isGrantGone = true;
    approveCeilingGrant($this, $client, $user, $organisation);

    expect(GrantBindingsService::query()->where('grant_id', $previousGrantId)->value('revoked_at'))->not->toBeNull();
});

it('rejects a product grant that does not match the approved client and owner', function (string $mismatch): void {
    $this->enableOAuth();
    $client = $this->createClient();
    $user = $this->createUser();
    $grantId = match ($mismatch) {
        'invalid ID' => 'invalid',
        'uppercase ID' => '9F1C2E4A-0B7D-4E3A-9C55-2D6F8A1B3C4D',
        default => (string) Str::uuid7(),
    };
    $grant = new GrantRecordData(
        $grantId, $mismatch === 'client' ? (string) Str::uuid7() : (string) $client->getKey(),
        $mismatch === 'owner' ? (string) $this->createUser()->getKey() : (string) $user->getKey(),
        $mismatch === 'revoked', [], null, null,
    );
    $store = Mockery::mock(GrantStoreContract::class);
    $store->shouldReceive('replace')->once()->andReturn($grant);
    app()->instance(GrantStoreContract::class, $store);
    McpOAuthRoutes::register();
    $page = $this->actingAs($user)->get($this->authorizeUrl($client), ['X-Inertia' => 'true'])->assertOk();
    $this->withoutExceptionHandling();

    expect(fn () => $this->post('/oauth/authorize', [
        'auth_token' => $page->json('props.authToken'), 'scopes' => ['mcp:read'], 'role' => 'editor', 'resources' => ['news'],
    ]))->toThrow(LogicException::class, 'The GrantStoreContract must return the new grant for the approved client and user.')
        ->and(GrantBindingsService::query()->exists())->toBeFalse()
        ->and(DB::table('resource_grants')->exists())->toBeFalse();
})->with(['invalid ID', 'uppercase ID', 'client', 'owner', 'revoked']);

it('refuses approvals when a Passport model uses a separate primary', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $page = $this->actingAs($this->createUser())->get($this->authorizeUrl($this->createClient()), ['X-Inertia' => 'true'])->assertOk();
    config(['database.connections.approval_split' => ['driver' => 'sqlite', 'database' => ':memory:']]);
    $refreshTokenModel = Passport::refreshTokenModel();
    $separateRefreshToken = new class extends RefreshToken
    {
        protected $connection = 'approval_split';
    };
    Passport::useRefreshTokenModel($separateRefreshToken::class);
    $this->withoutExceptionHandling();

    try {
        expect(fn () => $this->post('/oauth/authorize', [
            'auth_token' => $page->json('props.authToken'), 'scopes' => ['mcp:read'], 'role' => 'editor', 'resources' => ['news'],
        ]))->toThrow(LogicException::class, 'OAuth approval requires consent, Passport and Access to share a database connection.')
            ->and(GrantBindingsService::query()->exists())->toBeFalse();
    } finally {
        Passport::useRefreshTokenModel($refreshTokenModel);
        DB::purge('approval_split');
    }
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

it('refuses to mint tokens for codes whose stored grant or tenant context was lost', function (string $change): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['code' => $code] = $this->obtainAuthorizationCode($client);
    $exchange = OAuthAuthCodeExchange::query()->sole();
    $snapshot = OAuthAuthCodeExchange::query()->whereKey($exchange->getKey());

    match ($change) {
        'deleted snapshot' => $snapshot->delete(),
        'tenant mismatch' => $snapshot->update(['organisation_id' => (string) Str::uuid7()]),
        'consumed snapshot' => $snapshot->update(['expires_at' => null]),
        'missing grant' => $snapshot->update(['grant_id' => (string) Str::uuid7()]),
    };

    $this->post('/oauth/token', $this->codeExchange($client, $code))->assertBadRequest()->assertJsonPath('error', 'invalid_grant');
    expect(Passport::token()->newQuery()->exists())->toBeFalse()
        ->and(Passport::authCode()->newQuery()->whereKey($exchange->getKey())->sole()->getAttribute('revoked'))->toBeTrue();
})->with(['deleted snapshot', 'tenant mismatch', 'consumed snapshot', 'missing grant']);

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

it('refuses to record a denial with invalid server-provided organisation attribution', function (string $organisationId): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    app(GrantCeilingContract::class)->denialOrganisationId = $organisationId;
    $page = $this->actingAs($this->createUser())->get($this->authorizeUrl($this->createClient()), ['X-Inertia' => 'true'])->assertOk();
    $this->withoutExceptionHandling();

    expect(fn () => $this->delete('/oauth/authorize', ['auth_token' => $page->json('props.authToken')]))
        ->toThrow(LogicException::class, 'Consent attribution requires a lowercase organisation UUID.')
        ->and(OAuthConsentRecord::query()->exists())->toBeFalse();
})->with(['invalid UUID' => 'invalid', 'uppercase UUID' => '9F1C2E4A-0B7D-4E3A-9C55-2D6F8A1B3C4D']);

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

it('rolls back a live ceiling that grants a broader choice than the user approved', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    $user = $this->createUser();
    app(GrantCeilingContract::class)->isIssuingAllResources = true;
    $page = $this->actingAs($user)->get($this->authorizeUrl($client), ['X-Inertia' => 'true'])->assertOk();

    $this->post('/oauth/authorize', [
        'auth_token' => $page->json('props.authToken'),
        'scopes' => ['mcp:read'],
        'role' => 'editor',
        'resources' => ['news'],
    ])->assertForbidden();

    expect(GrantBindingsService::query()->exists())->toBeFalse()
        ->and(OAuthConsentRecord::query()->exists())->toBeFalse()
        ->and(Passport::authCode()->newQuery()->exists())->toBeFalse()
        ->and(DB::table('resource_grants')->exists())->toBeFalse()
        ->and(DB::table('principals')->where('type', 'ceiling')->exists())->toBeFalse();
});

it('lets products retire the exact binding transactionally and preserves the first retirement time', function (): void {
    $this->travelTo(now()->startOfSecond());
    $this->enableOAuth();
    $client = $this->createClient();
    $user = $this->createUser();
    $grantId = '9f1c2e4a-0b7d-4e3a-9c55-2d6f8a1b3c4d';
    $grant = new GrantRecordData($grantId, (string) $client->getKey(), (string) $user->getKey(), false, ['mcp:use'], null, null);
    $this->grantStore()->seed($grant);
    $otherGrant = new GrantRecordData((string) Str::uuid7(), $grant->clientId, (string) $this->createUser()->getKey(), false, ['mcp:use'], null, null);
    $this->grantStore()->seed($otherGrant);
    $retireBinding = app(RetireGrantBindingAction::class);

    expect(fn () => $retireBinding->execute('invalid'))->toThrow(InvalidArgumentException::class);
    DB::beginTransaction();
    $retireBinding->execute(strtoupper($grantId));
    expect(app(GrantBindingsService::class)->activeFor($grant))->toBeNull();
    DB::rollBack();
    expect(app(GrantBindingsService::class)->activeFor($grant))->not->toBeNull();

    $retireBinding->execute($grantId);
    $retiredAt = GrantBindingsService::query()->where('grant_id', $grantId)->value('revoked_at');
    $this->travel(1)->seconds();
    $retireBinding->execute($grantId);
    expect($retiredAt)->not->toBeNull()
        ->and(GrantBindingsService::query()->where('grant_id', $grantId)->value('revoked_at'))->toBe($retiredAt)
        ->and(app(GrantBindingsService::class)->activeFor($otherGrant))->not->toBeNull();
});

it('prunes retired or expired credential bindings at the retention deadline', function (): void {
    $this->travelTo(now()->startOfSecond());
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
    GrantBindingsService::query()->where('client_id', $retainedClient->getKey())->update(['revoked_at' => now('UTC')->subDays(90)]);
    $retiredCeiling = DB::table('principals')->where('id', GrantBindingsService::query()
        ->where('client_id', $retiredClient->getKey())->value('ceiling_principal_id'));
    expect(fn () => (clone $retiredCeiling)->delete())->toThrow(QueryException::class);

    $this->artisan('mcp-oauth:prune-revoked', ['--dry-run' => true])->expectsOutput('Would purge 2 grant bindings.')->assertSuccessful();
    expect(GrantBindingsService::query()->count())->toBe(3);
    $this->artisan('mcp-oauth:prune-revoked')->expectsOutput('Purged 2 grant bindings.')->assertSuccessful();
    expect(GrantBindingsService::query()->pluck('client_id')->all())->toBe([$retainedClient->getKey()])
        ->and($retiredCeiling->delete())->toBe(1);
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
        ->and($bindings->activeFor(new GrantRecordData($grant->id, (string) Str::uuid7(), $userIdentifier, false, ['mcp:use'], null, null)))->toBeNull()
        ->and($bindings->activeFor(new GrantRecordData($grant->id, $grant->clientId, (string) $this->createUser()->getKey(), false, ['mcp:use'], null, null)))->toBeNull();

    DB::enableQueryLog();

    try {
        expect($bindings->principalId($userIdentifier.' ', null))->toBeNull()
            ->and($bindings->principalId('0'.$userIdentifier, null))->toBeNull()
            ->and($bindings->principalId('-'.$userIdentifier, null))->toBeNull()
            ->and($bindings->principalId('', null))->toBeNull()
            ->and($bindings->hasLiveCeiling('invalid-id', $binding->principalId, null))->toBeFalse()
            ->and($bindings->hasLiveCeiling(strtoupper($binding->ceilingPrincipalId), $binding->principalId, null))->toBeFalse()
            ->and(DB::getQueryLog())->toBe([]);

        expect($bindings->principalId('0', null))->toBeNull()
            ->and(DB::getQueryLog())->toHaveCount(1)
            ->and(DB::getQueryLog()[0]['bindings'])->toContain(0);
    } finally {
        DB::disableQueryLog();
        DB::flushQueryLog();
    }

    GrantBindingsService::query()->where('grant_id', $grant->id)->update(['ceiling_version' => 3]);
    $pdo = DB::connection()->getPdo();
    $previousStringifyFetches = $pdo->getAttribute(PDO::ATTR_STRINGIFY_FETCHES);
    $pdo->setAttribute(PDO::ATTR_STRINGIFY_FETCHES, true);

    try {
        expect($bindings->activeFor($grant)?->ceilingVersion)->toBe(3);
    } finally {
        $pdo->setAttribute(PDO::ATTR_STRINGIFY_FETCHES, $previousStringifyFetches);
    }
});
