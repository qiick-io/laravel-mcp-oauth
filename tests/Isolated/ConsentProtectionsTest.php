<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Qiick\McpOAuth\Actions\RevokeUserOAuthGrantsAction;
use Qiick\McpOAuth\Contracts\ConsentProviderContract;
use Qiick\McpOAuth\Contracts\ConsentStepUpContract;
use Qiick\McpOAuth\Data\ConsentOptionData;
use Qiick\McpOAuth\Data\ConsentOptionsData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Testing\FakeConsentProvider;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Symfony\Component\HttpKernel\Exception\HttpException;

uses(AuthorizeFlowTestCase::class);

it('asks for fresh confirmation on approval and leaves deny available without it', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $stepUp = new class implements ConsentStepUpContract
    {
        public ?string $confirmedTarget = null;

        public bool $isImpersonating = false;

        public ?int $confirmedAt = null;

        public function ensureConfirmed(Request $request, Authenticatable $user, string $purpose, string $target): void
        {
            if ($this->isImpersonating) {
                throw new HttpException(403);
            }

            if ($purpose !== 'mcp-oauth.approve' || $target !== $this->confirmedTarget
                || $this->confirmedAt === null || now()->getTimestamp() - $this->confirmedAt >= 300) {
                throw new HttpException(423, 'Fresh confirmation required.');
            }
        }
    };
    app()->instance(ConsentStepUpContract::class, $stepUp);
    $client = $this->createClient();
    $this->actingAs($this->createUser());

    $page = $this->get($this->authorizeUrl($client), ['X-Inertia' => 'true'])->assertOk()->assertJsonPath('props.isApprovalStepUpRequired', true);
    $approval = ['auth_token' => $page->json('props.authToken'), 'scopes' => ['mcp:read'], 'role' => 'editor', 'resources' => ['news']];

    $this->postJson('/oauth/authorize', $approval)->assertStatus(423);
    expect(OAuthConsentRecord::query()->count())->toBe(0);

    $stepUp->confirmedTarget = $approval['auth_token'];
    $stepUp->confirmedAt = now()->subMinutes(5)->getTimestamp();
    $this->postJson('/oauth/authorize', $approval)->assertStatus(423);
    $stepUp->confirmedAt = now()->getTimestamp();
    $stepUp->isImpersonating = true;
    $this->postJson('/oauth/authorize', $approval)->assertForbidden();
    $stepUp->isImpersonating = false;
    $this->withToken('mcp-token')->postJson('/oauth/authorize', $approval)->assertForbidden();
    $this->withoutToken();
    $this->post('/oauth/authorize', $approval)->assertRedirect();

    $stepUp->confirmedTarget = null;
    $page = $this->get($this->authorizeUrl($client), ['X-Inertia' => 'true'])->assertOk();
    $this->delete('/oauth/authorize', ['auth_token' => $page->json('props.authToken')])->assertRedirect();
    expect(OAuthConsentRecord::query()->orderBy('decision')->pluck('decision')->all())->toBe(['approved', 'denied']);
});

it('binds the continuation and the first decision to the originating browser cookie', function (): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.bind_consent_to_browser', true);
    McpOAuthRoutes::register();
    $this->actingAs($this->createUser());
    $url = 'https://mcp-oauth.test'.$this->authorizeUrl($this->createClient(), ['state' => 'original']);
    $initial = $this->get($url)->assertRedirect();
    $continuation = $initial->headers->get('Location');
    expect($continuation)->not->toBe($url);

    $cookie = $initial->getCookie('__Host-mcp-oauth-consent', decrypt: false);
    expect($cookie)->not->toBeNull()
        ->and($cookie->isSecure())->toBeTrue()
        ->and($cookie->isHttpOnly())->toBeTrue()
        ->and($cookie->getSameSite())->toBe('lax')
        ->and($cookie->getDomain())->toBeNull()
        ->and($cookie->getPath())->toBe('/');

    $this->get($continuation)->assertForbidden();
    $this->withUnencryptedCookie($cookie->getName(), $cookie->getValue())->get($continuation.'&state=altered')->assertForbidden();
    $this->get(str_replace('state=original', 'state=altered', $continuation))->assertForbidden();
    $this->get($url.'&mcp_consent[]=malformed')->assertForbidden();
    $page = $this->withUnencryptedCookie($cookie->getName(), $cookie->getValue())->get($continuation, ['X-Inertia' => 'true'])->assertOk();
    $authToken = $page->json('props.authToken');

    $otherCookie = $this->get($url)->assertRedirect()->getCookie($cookie->getName(), decrypt: false);
    $this->withCredentials()->withUnencryptedCookie($cookie->getName(), $otherCookie->getValue())
        ->postJson('https://mcp-oauth.test/oauth/authorize', ['auth_token' => $authToken])->assertForbidden();
    expect(OAuthConsentRecord::query()->count())->toBe(0);

    $denial = $this->withUnencryptedCookie($cookie->getName(), $cookie->getValue())
        ->delete('https://mcp-oauth.test/oauth/authorize', ['auth_token' => $authToken])->assertRedirect();
    $denial->assertCookieExpired($cookie->getName());
    $this->get($continuation)->assertForbidden();
    $this->delete('https://mcp-oauth.test/oauth/authorize', ['auth_token' => $authToken])->assertForbidden();
});

it('preserves a bound continuation across login and expires it after ten minutes', function (): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.bind_consent_to_browser', true);
    McpOAuthRoutes::register();
    $this->freezeSecond();

    $initial = $this->get('https://mcp-oauth.test'.$this->authorizeUrl($this->createClient(), ['state' => 'state with space']))->assertRedirect();
    $continuation = $initial->headers->get('Location');
    $cookie = $initial->getCookie('__Host-mcp-oauth-consent', decrypt: false);

    $this->withUnencryptedCookie($cookie->getName(), $cookie->getValue())->get($continuation)->assertRedirect(route('login'))
        ->assertSessionHas('url.intended', $continuation);
    $this->actingAs($this->createUser())->get($continuation, ['X-Inertia' => 'true'])->assertOk();
    $this->travel(10)->minutes();
    $this->get($continuation)->assertForbidden();
});

it('keeps a bound approval retryable after field validation and expires its cookie after commit', function (): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.bind_consent_to_browser', true);
    McpOAuthRoutes::register();
    $this->actingAs($this->createUser());
    $url = 'https://mcp-oauth.test'.$this->authorizeUrl($this->createClient());
    $initial = $this->get($url)->assertRedirect();
    $cookie = $initial->getCookie('__Host-mcp-oauth-consent', decrypt: false);
    $page = $this->withUnencryptedCookie($cookie->getName(), $cookie->getValue())
        ->get($initial->headers->get('Location'), ['X-Inertia' => 'true'])->assertOk();
    $approval = ['auth_token' => $page->json('props.authToken'), 'scopes' => ['mcp:read'], 'role' => 'editor', 'resources' => ['news']];

    $this->withCredentials()->postJson('https://mcp-oauth.test/oauth/authorize', [...$approval, 'scopes' => []])->assertUnprocessable()
        ->assertCookieMissing($cookie->getName());
    $this->post('https://mcp-oauth.test/oauth/authorize', $approval)->assertRedirect()->assertCookieExpired($cookie->getName());
    $this->postJson('https://mcp-oauth.test/oauth/authorize', $approval)->assertForbidden();
    expect(OAuthConsentRecord::query()->sole()->getAttribute('decision'))->toBe('approved');
});

it('requires explicit selection of a sensitive scope and preserves the approved subset', function (): void {
    $provider = $this->enableOAuth(new ConsentOptionsData(
        scopes: [new ConsentOptionData('mcp:read', 'Read', true), new ConsentOptionData('mcp:write', 'Write', true, isSensitive: true)],
        roles: [], resources: [], isResourceSelectionRequired: false, canGrant: true,
    ));
    McpOAuthRoutes::register();
    $this->actingAs($this->createUser());
    $page = $this->get($this->authorizeUrl($this->createClient()), ['X-Inertia' => 'true'])->assertOk()
        ->assertJsonPath('props.options.scopes.1.isSensitive', true);
    $approval = ['auth_token' => $page->json('props.authToken'), 'scopes' => ['mcp:write']];

    $this->postJson('/oauth/authorize', $approval)->assertUnprocessable()->assertJsonValidationErrors('sensitive_scopes');
    $this->postJson('/oauth/authorize', [...$approval, 'scopes' => ['mcp:read'], 'sensitive_scopes' => ['mcp:write']])
        ->assertUnprocessable()->assertJsonValidationErrors('sensitive_scopes');
    $this->post('/oauth/authorize', [...$approval, 'sensitive_scopes' => ['mcp:write']])->assertRedirect();

    expect(OAuthConsentRecord::query()->sole()->getAttribute('metadata'))->toBe(['sensitive_scopes' => ['mcp:write']]);
    expect($provider->validatedDecisions[0]->sensitiveScopes)->toBe(['mcp:write']);
});

it('discards an approval already in flight when the account’s sessions are revoked', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $user = $this->createUser();
    $this->actingAs($user);
    app()->instance(ConsentProviderContract::class, new FakeConsentProvider(
        new ConsentOptionsData([new ConsentOptionData('mcp:read', 'Read', true)], [], [], false, true),
        static function () use ($user): void {
            app(RevokeUserOAuthGrantsAction::class)->execute($user, RevocationReasonEnum::SessionsRevoked);
        },
    ));
    $page = $this->get($this->authorizeUrl($this->createClient()), ['X-Inertia' => 'true'])->assertOk();

    $this->postJson('/oauth/authorize', ['auth_token' => $page->json('props.authToken'), 'scopes' => ['mcp:read']])->assertForbidden();

    expect(OAuthConsentRecord::query()->count())->toBe(0)->and($this->grantStore()->activeForUser($user))->toBe([]);
});

it('restarts consent when sensitivity changes after the user saw the scope', function (): void {
    $scopeOptions = static fn (bool $isSensitive): ConsentOptionsData => new ConsentOptionsData(
        [new ConsentOptionData('mcp:read', 'Read', true, isSensitive: $isSensitive)], [], [], false, true,
    );
    $this->enableOAuth($scopeOptions(false));
    McpOAuthRoutes::register();
    $this->actingAs($this->createUser());
    $page = $this->get($this->authorizeUrl($this->createClient()), ['X-Inertia' => 'true'])->assertOk();
    app()->instance(ConsentProviderContract::class, new FakeConsentProvider($scopeOptions(true)));

    $approval = ['auth_token' => $page->json('props.authToken'), 'scopes' => ['mcp:read'], 'sensitive_scopes' => ['mcp:read']];
    $this->postJson('/oauth/authorize', $approval)->assertConflict();
    $this->postJson('/oauth/authorize', $approval)->assertForbidden();
    expect(OAuthConsentRecord::query()->count())->toBe(0);
});
