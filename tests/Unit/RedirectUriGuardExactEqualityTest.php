<?php

declare(strict_types=1);

use Qiick\McpOAuth\RedirectUriGuard;

it('compares registered HTTPS scheme and host spelling byte for byte', function (): void {
    $guard = new RedirectUriGuard;

    expect($guard->hasRegisteredRedirectUri(
        ['https://App.Example/callback'],
        'HTTPS://app.example/callback',
    ))->toBeFalse();
});

it('refuses equality when only the host differs', function (): void {
    $guard = new RedirectUriGuard;

    // Survives BooleanAndToBooleanOr on the host conjunct (evil ≈ app).
    expect($guard->hasRegisteredRedirectUri(
        ['https://app.example/callback'],
        'https://evil.example/callback',
    ))->toBeFalse();
});

it('refuses equality when only the scheme differs', function (): void {
    $guard = new RedirectUriGuard;

    expect($guard->hasRegisteredRedirectUri(
        ['http://localhost/callback'],
        'https://localhost/callback',
    ))->toBeFalse();
});

it('refuses equality when only the path differs', function (): void {
    $guard = new RedirectUriGuard;

    expect($guard->hasRegisteredRedirectUri(
        ['https://app.example/callback'],
        'https://app.example/other',
    ))->toBeFalse();
});

it('refuses equality when the query string differs', function (): void {
    $guard = new RedirectUriGuard;

    expect($guard->hasRegisteredRedirectUri(
        ['https://app.example/callback?x=1'],
        'https://app.example/callback?x=2',
    ))->toBeFalse();
});

it('accepts a changed port on an HTTP loopback redirect', function (): void {
    $guard = new RedirectUriGuard;

    expect($guard->hasRegisteredRedirectUri(
        ['http://127.0.0.1:8080/callback'],
        'http://127.0.0.1:9090/callback',
    ))->toBeTrue();
});

it('treats identical ports and query strings as equal', function (): void {
    $guard = new RedirectUriGuard;

    expect($guard->hasRegisteredRedirectUri(
        ['http://127.0.0.1:8080/callback?x=1'],
        'http://127.0.0.1:8080/callback?x=1',
    ))->toBeTrue()
        ->and($guard->hasRegisteredRedirectUri(
            ['https://app.example/callback'],
            'https://app.example/callback',
        ))->toBeTrue();
});

it('refuses equality when only one side has a query', function (): void {
    $guard = new RedirectUriGuard;

    expect($guard->hasRegisteredRedirectUri(
        ['https://app.example/callback'],
        'https://app.example/callback?x=1',
    ))->toBeFalse();
});

it('refuses a mismatch when either URI contains a fragment', function (): void {
    $guard = new RedirectUriGuard;

    expect($guard->hasRegisteredRedirectUri(['https://app.example/cb#frag'], 'https://app.example/cb'))->toBeFalse()
        ->and($guard->hasRegisteredRedirectUri(['https://app.example/cb'], 'https://app.example/cb#frag'))->toBeFalse();
});

it('matches only a registered redirect from a list of callbacks', function (): void {
    $guard = new RedirectUriGuard;
    $registeredUris = ['https://app.example/callback', 'https://another.example/callback'];

    expect($guard->hasRegisteredRedirectUri($registeredUris, 'https://another.example/callback'))->toBeTrue()
        ->and($guard->hasRegisteredRedirectUri($registeredUris, 'https://app.example/other'))->toBeFalse()
        ->and($guard->hasRegisteredRedirectUri($registeredUris, 'https://app.example/callback?x=1'))->toBeFalse();
});

it('matches a registered redirect with only the HTTP loopback port allowed to vary', function (string $registeredUri, string $redirectUri, bool $isMatch): void {
    expect((new RedirectUriGuard)->hasRegisteredRedirectUri([$registeredUri], $redirectUri))->toBe($isMatch);
})->with([
    'portless registration' => ['http://localhost/cb', 'http://localhost:50074/cb', true],
    'changed port and identical query' => ['http://127.0.0.1:3000/cb?mode=x', 'http://127.0.0.1:50074/cb?mode=x', true],
    'maximum port' => ['http://[::1]/cb', 'http://[::1]:65535/cb', true],
    'out of range port' => ['http://[::1]/cb', 'http://[::1]:65536/cb', false],
    'host case' => ['http://localhost/cb', 'http://LOCALHOST:50074/cb', false],
    'host suffix' => ['http://localhost/cb', 'http://localhost.example:50074/cb', false],
    'mapped IPv4' => ['http://127.0.0.1/cb', 'http://[::ffff:127.0.0.1]:50074/cb', false],
    'userinfo' => ['http://localhost/cb', 'http://localhost:50074@example.com/cb', false],
    'empty query' => ['http://localhost/cb', 'http://localhost:50074/cb?', false],
    'fragment' => ['http://localhost/cb', 'http://localhost:50074/cb#fragment', false],
    'HTTPS loopback port' => ['https://localhost/cb', 'https://localhost:50074/cb', false],
    'HTTPS non-loopback port' => ['https://app.example/cb', 'https://app.example:443/cb', false],
    'HTTPS exact' => ['https://app.example/cb', 'https://app.example/cb', true],
]);
