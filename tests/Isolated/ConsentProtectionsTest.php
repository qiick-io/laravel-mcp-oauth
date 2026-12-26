<?php

declare(strict_types=1);

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Sleep;
use Qiick\McpOAuth\Actions\RevokeUserOAuthGrantsAction;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\ConsentProviderContract;
use Qiick\McpOAuth\Contracts\ConsentStepUpContract;
use Qiick\McpOAuth\Contracts\ConsentViewContract;
use Qiick\McpOAuth\Data\ConsentOptionData;
use Qiick\McpOAuth\Data\ConsentOptionsData;
use Qiick\McpOAuth\Data\ConsentPageData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Internal\BrowserAuthorizationService;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\ConsentBrowserService;
use Qiick\McpOAuth\Services\PendingAuthorizationRequestService;
use Qiick\McpOAuth\Testing\FakeConsentProvider;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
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
    $this->post('/oauth/authorize', $approval, ['Authorization' => 'Basic '.base64_encode('preview:password')])->assertRedirect();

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
    $initial = $this->get($url)->assertRedirect()->assertHeader('Referrer-Policy', 'no-referrer')->assertHeader('Cache-Control', 'no-store, private');
    $continuation = $initial->headers->get('Location');
    expect($continuation)->not->toBe($url);

    $cookie = $initial->getCookie('__Host-mcp-oauth-consent', decrypt: false);
    expect($cookie)->not->toBeNull()
        ->and($cookie->isSecure())->toBeTrue()
        ->and($cookie->isHttpOnly())->toBeTrue()
        ->and($cookie->isRaw())->toBeFalse()
        ->and($cookie->getSameSite())->toBe('lax')
        ->and($cookie->getDomain())->toBeNull()
        ->and($cookie->getPath())->toBe('/');

    $this->get($continuation)->assertForbidden();
    $this->withUnencryptedCookie($cookie->getName(), $cookie->getValue())->get($continuation.'&state=altered')->assertForbidden();
    $this->get(str_replace('state=original', 'state=altered', $continuation))->assertForbidden();
    $this->get($url.'&mcp_consent[]=malformed')->assertForbidden();
    $page = $this->withUnencryptedCookie($cookie->getName(), $cookie->getValue())->get($continuation, ['X-Inertia' => 'true'])->assertOk()
        ->assertHeader('Referrer-Policy', 'same-origin')->assertHeader('Cache-Control', 'no-store, private');
    $authToken = $page->json('props.authToken');

    $otherStart = $this->get($url)->assertRedirect();
    expect($otherStart->headers->get('Location'))->not->toBe($continuation);
    $otherCookie = $otherStart->getCookie($cookie->getName(), decrypt: false);
    $this->withCredentials()->withUnencryptedCookie($cookie->getName(), $otherCookie->getValue())
        ->postJson('https://mcp-oauth.test/oauth/authorize', ['auth_token' => $authToken])->assertForbidden();
    expect(OAuthConsentRecord::query()->count())->toBe(0);

    $denial = $this->withUnencryptedCookie($cookie->getName(), $cookie->getValue())
        ->delete('https://mcp-oauth.test/oauth/authorize', ['auth_token' => $authToken])->assertRedirect();
    $denial->assertCookieExpired($cookie->getName());
    $expired = $denial->getCookie($cookie->getName());
    expect($expired?->getValue())->toBe('')
        ->and($expired?->getExpiresTime())->toBe(1);
    $this->get($continuation)->assertForbidden();
    $this->delete('https://mcp-oauth.test/oauth/authorize', ['auth_token' => $authToken])->assertForbidden();
});

it('refuses browser binding when the original wire query is missing', function (): void {
    $request = Request::create('https://mcp-oauth.test/oauth/authorize?response_type=code');
    $request->server->remove('QUERY_STRING');

    expect(fn () => app(ConsentBrowserService::class)->authorize($request, '/oauth/authorize'))
        ->toThrow(AccessDeniedHttpException::class, 'This consent request is unavailable.');
});

it('refuses a decision when the pending request has a proof but the browser supplies no cookie', function (): void {
    config()->set('mcp-oauth.bind_consent_to_browser', true);
    $request = Request::create('https://mcp-oauth.test/oauth/authorize', 'POST');

    expect(fn () => app(ConsentBrowserService::class)->requireMatch($request, hash('sha256', 'originating browser')))
        ->toThrow(AccessDeniedHttpException::class, 'This consent request is unavailable.');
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

it('gives a consent page its full decision window after a slow sign-in', function (): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.bind_consent_to_browser', true);
    McpOAuthRoutes::register();
    $this->freezeSecond();

    $initial = $this->get('https://mcp-oauth.test'.$this->authorizeUrl($this->createClient()))->assertRedirect();
    $continuation = $initial->headers->get('Location');
    $cookie = $initial->getCookie('__Host-mcp-oauth-consent', decrypt: false);
    $this->withUnencryptedCookie($cookie->getName(), $cookie->getValue())->get($continuation)->assertRedirect(route('login'));
    $this->travel(9)->minutes();
    $page = $this->actingAs($this->createUser())->get($continuation, ['X-Inertia' => 'true'])->assertOk();
    $pageCookie = $page->getCookie($cookie->getName(), decrypt: false);
    expect($pageCookie?->getExpiresTime())->toBe(now()->addMinutes(10)->getTimestamp());

    $this->travel(2)->minutes();
    $reloaded = $this->withUnencryptedCookie($pageCookie->getName(), $pageCookie->getValue())->get($continuation, ['X-Inertia' => 'true'])
        ->assertOk()->assertCookieMissing($pageCookie->getName());
    $this->travel(7)->minutes();
    $this->withUnencryptedCookie($pageCookie->getName(), $pageCookie->getValue())
        ->delete('https://mcp-oauth.test/oauth/authorize', ['auth_token' => $reloaded->json('props.authToken')])->assertRedirect();
});

it('refuses null or mixed authorization header values on browser routes', function (array $headers): void {
    expect(BrowserAuthorizationService::hasAllowedHeaders($headers))->toBeFalse();
})->with([[[null]], [['Basic cHJldmlldzpwYXNzd29yZA==', 'Bearer token']]]);

it('rejects a non-string prompt as an invalid authorization request', function (bool $hasBinding): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.bind_consent_to_browser', $hasBinding);
    McpOAuthRoutes::register();
    $this->getJson($this->authorizeUrl($this->createClient(), ['prompt' => ['none']]))->assertBadRequest()
        ->assertJsonPath('error', 'invalid_request');
})->with([true, false]);

it('preserves a noninteractive OAuth error with whitespace around none', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $client = $this->createClient();
    ['user' => $user] = $this->obtainAuthorizationCode($client);
    config()->set('mcp-oauth.bind_consent_to_browser', true);
    $response = $this->actingAs($user)->get($this->authorizeUrl($client, ['prompt' => "none\t consent"]))->assertRedirect()
        ->assertCookieMissing('__Host-mcp-oauth-consent');

    expect($response->headers->get('Location'))->toStartWith(AuthorizeFlowTestCase::REGISTERED_REDIRECT_URI)
        ->toContain('error=consent_required');
});

it('keeps continuation claims in their own cache namespace', function (): void {
    expect(ConsentBrowserService::claimKey('consent-hash'))->toBe('mcp-oauth:consent-browser-claim:v1:consent-hash');
});

it('preserves a product’s unrelated intended URL when its bound consent view redirects', function (): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.bind_consent_to_browser', true);
    McpOAuthRoutes::register();
    app()->instance(ConsentViewContract::class, new class implements ConsentViewContract
    {
        public function render(array $parameters, ConsentPageData $page): Response
        {
            return new RedirectResponse('/product-consent');
        }
    });
    $this->actingAs($this->createUser())->withSession(['url.intended' => '/unrelated']);
    $initial = $this->get('https://mcp-oauth.test'.$this->authorizeUrl($this->createClient()))->assertRedirect();
    $cookie = $initial->getCookie('__Host-mcp-oauth-consent', decrypt: false);

    $this->withUnencryptedCookie($cookie->getName(), $cookie->getValue())->get($initial->headers->get('Location'))
        ->assertRedirect('/product-consent')->assertSessionHas('url.intended', '/unrelated');
});

it('clears cached consent pages and bounds the cancellation marker during an account change', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $this->freezeSecond();
    $user = $this->createUser();
    $userIdentifier = (string) $user->getKey();
    $this->actingAs($user)->get($this->authorizeUrl($this->createClient()), ['X-Inertia' => 'true'])->assertOk();
    expect(Cache::has(PendingAuthorizationRequestService::pendingKey($userIdentifier)))->toBeTrue();

    app(RevokeUserOAuthGrantsAction::class)->execute($user, RevocationReasonEnum::SignedOutEverywhere);

    $markerKey = PendingAuthorizationRequestService::lifecycleKey($userIdentifier);
    expect(Cache::has(PendingAuthorizationRequestService::pendingKey($userIdentifier)))->toBeFalse()
        ->and(Cache::get($markerKey))->toBeString();
    $this->travel(599)->seconds();
    expect(Cache::has($markerKey))->toBeTrue();
    $this->travel(1)->seconds();
    expect(Cache::has($markerKey))->toBeFalse();
});

it('discards an old page without a browser proof when binding is newly enabled', function (): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.bind_consent_to_browser', false);
    McpOAuthRoutes::register();
    $this->actingAs($this->createUser());
    $page = $this->get($this->authorizeUrl($this->createClient()), ['X-Inertia' => 'true'])->assertOk();

    config()->set('mcp-oauth.bind_consent_to_browser', true);
    $this->deleteJson('/oauth/authorize', ['auth_token' => $page->json('props.authToken')])->assertForbidden();
});

it('counts the cookie redirect and both guest continuations toward the authorize limit', function (): void {
    $this->enableOAuth();
    config()->set('mcp-oauth.bind_consent_to_browser', true);
    McpOAuthRoutes::register();
    RateLimiter::for('mcp-oauth-authorize', static fn (): Limit => Limit::perMinute(2)->by('browser-consent'));

    $initial = $this->get('https://mcp-oauth.test'.$this->authorizeUrl($this->createClient()))->assertRedirect();
    $continuation = $initial->headers->get('Location');
    $cookie = $initial->getCookie('__Host-mcp-oauth-consent', decrypt: false);
    $this->withUnencryptedCookie($cookie->getName(), $cookie->getValue())->get($continuation)->assertRedirect(route('login'));
    $this->actingAs($this->createUser())->get($continuation)->assertTooManyRequests();
});

it('fences a stalled approval if a security change takes over after the short lease expires', function (): void {
    $this->enableOAuth();
    McpOAuthRoutes::register();
    $user = $this->createUser();
    $this->actingAs($user)->freezeSecond();
    app()->instance(AuditLoggerContract::class, new class implements AuditLoggerContract
    {
        public function record(string $event, ?Authenticatable $causer, ?string $grantId, array $properties): void
        {
            if ($event !== 'oauth_consent_approved' || $causer === null) {
                return;
            }

            $userIdentifier = (string) $causer->getAuthIdentifier();
            $lockKey = 'mcp-oauth:grant-lifecycle:v1:'.hash('sha256', $userIdentifier);
            expect(Cache::lock($lockKey)->get())->toBeFalse();
            Date::setTestNow(now()->addSeconds(30));
            expect(Cache::lock($lockKey)->get(static function () use ($userIdentifier): bool {
                app(PendingAuthorizationRequestService::class)->invalidateAfterAccountChange($userIdentifier);

                return true;
            }))->toBeTrue();
        }
    });
    $page = $this->get($this->authorizeUrl($this->createClient()), ['X-Inertia' => 'true'])->assertOk();

    $this->postJson('/oauth/authorize', [
        'auth_token' => $page->json('props.authToken'), 'scopes' => ['mcp:read'], 'role' => 'editor', 'resources' => ['news'],
    ])->assertForbidden();
    expect(OAuthConsentRecord::query()->count())->toBe(0);
});

it('waits at most ten seconds when another request holds the approval lock', function (): void {
    $this->freezeSecond();
    Sleep::fake();
    Sleep::syncWithCarbon();
    $userIdentifier = '42';
    $lock = Cache::lock('mcp-oauth:grant-lifecycle:v1:'.hash('sha256', $userIdentifier), 30);
    expect($lock->get())->toBeTrue();
    $startedAt = now();

    try {
        expect(fn () => app(PendingAuthorizationRequestService::class)->duringGrantLifecycle($userIdentifier, static fn (): bool => true, isApproval: true))
            ->toThrow(LockTimeoutException::class);
        expect((int) $startedAt->diffInMilliseconds(now()))->toBe(9_750);
    } finally {
        $lock->release();
    }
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
        scopes: [
            new ConsentOptionData('mcp:read', 'Read', true),
            new ConsentOptionData('mcp:write', 'Write', true, isSensitive: true),
            new ConsentOptionData('mcp:archive', 'Archive', true, isSensitive: true),
            new ConsentOptionData('mcp:delete', 'Delete', true, isSensitive: true),
        ],
        roles: [], resources: [], isResourceSelectionRequired: false, canGrant: true,
    ));
    McpOAuthRoutes::register();
    $this->actingAs($this->createUser());
    $page = $this->get($this->authorizeUrl($this->createClient()), ['X-Inertia' => 'true'])->assertOk()
        ->assertJsonPath('props.options.scopes.1.isSensitive', true);
    $approval = ['auth_token' => $page->json('props.authToken'), 'scopes' => ['mcp:write', 'mcp:delete']];

    $this->postJson('/oauth/authorize', $approval)->assertUnprocessable()->assertJsonValidationErrors('sensitive_scopes');
    $this->postJson('/oauth/authorize', [...$approval, 'scopes' => ['mcp:read'], 'sensitive_scopes' => ['mcp:write']])
        ->assertUnprocessable()->assertJsonValidationErrors('sensitive_scopes');
    $this->postJson('/oauth/authorize', [...$approval, 'sensitive_scopes' => ['write' => 'mcp:write', 'delete' => 'mcp:delete']])
        ->assertUnprocessable()->assertJsonValidationErrors('sensitive_scopes');
    $this->postJson('/oauth/authorize', [...$approval, 'sensitive_scopes' => [null, 42, 'mcp:write', 'mcp:write']])
        ->assertUnprocessable()->assertJsonValidationErrors(['sensitive_scopes.0', 'sensitive_scopes.1', 'sensitive_scopes.2', 'sensitive_scopes.3']);
    $this->post('/oauth/authorize', [...$approval, 'sensitive_scopes' => ['mcp:write', 'mcp:delete']])->assertRedirect();

    expect(OAuthConsentRecord::query()->sole()->getAttribute('metadata'))->toBe(['sensitive_scopes' => ['mcp:delete', 'mcp:write']]);
    expect($provider->validatedDecisions[0]->sensitiveScopes)->toBe(['mcp:delete', 'mcp:write']);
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
    $this->postJson('/oauth/authorize', ['auth_token' => $page->json('props.authToken'), 'scopes' => ['mcp:read']])->assertForbidden();

    expect(OAuthConsentRecord::query()->count())->toBe(0)->and($this->grantStore()->activeForUser($user))->toBe([])
        ->and(Cache::get(PendingAuthorizationRequestService::lifecycleKey((string) $user->getKey())))->toBeString();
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

it('binds consent to the browser by default', function (): void {
    $this->enableOAuth();
    $productConfig = config()->array('mcp-oauth');
    unset($productConfig['bind_consent_to_browser']);
    config()->set('mcp-oauth', $productConfig);
    McpOAuthRoutes::register();

    expect((require __DIR__.'/../../config/mcp-oauth.php')['bind_consent_to_browser'])->toBeTrue();
    $this->actingAs($this->createUser())->get('https://mcp-oauth.test'.$this->authorizeUrl($this->createClient()))
        ->assertRedirect()->assertCookie('__Host-mcp-oauth-consent');
});
