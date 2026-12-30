<?php

declare(strict_types=1);

use Laravel\Passport\Client;
use Qiick\McpOAuth\Internal\BlockedHostCatalog;
use Qiick\McpOAuth\RedirectUriGuard;

/**
 * Red-first gates for adversarial #6: one canonical parse for every check.
 */
it('B2: registration and host parsing both refuse userinfo', function (string $uri): void {
    config()->set('mcp.custom_schemes', []);
    $guard = new RedirectUriGuard;

    expect($guard->isAcceptableForRegistration($uri))->toBeFalse()
        ->and(fn () => $guard->hostOf($uri))->toThrow(InvalidArgumentException::class);
})->with([
    'user' => ['https://user@evil.com/cb'],
    'user:pass' => ['https://user:pass@evil.com/cb'],
    'pass only' => ['https://:secret@evil.com/cb'],
    'evil@good' => ['https://evil.com@good.example/cb'],
]);

it('B1: registration refuses backslash authority confusion', function (): void {
    config()->set('mcp.custom_schemes', []);
    $guard = new RedirectUriGuard(new BlockedHostCatalog(['evil.com']));
    $uri = 'https://evil.com\\@good.example/cb';

    expect($guard->isAcceptableForRegistration($uri))->toBeFalse()
        ->and(fn () => $guard->hostOf($uri))->toThrow(InvalidArgumentException::class);
});

it('N2: registration and host parsing both refuse fragments', function (): void {
    config()->set('mcp.custom_schemes', []);
    $guard = new RedirectUriGuard;
    $uri = 'https://app.example/cb#frag';

    expect($guard->isAcceptableForRegistration($uri))->toBeFalse()
        ->and(fn () => $guard->hostOf($uri))->toThrow(InvalidArgumentException::class);
});

it('N1: registration refuses non-loopback http (RFC 8252)', function (): void {
    config()->set('mcp.custom_schemes', []);
    $guard = new RedirectUriGuard;

    expect($guard->isAcceptableForRegistration('http://evil.example/cb'))->toBeFalse()
        ->and($guard->isAcceptableForRegistration('http://127.0.0.1/cb'))->toBeTrue()
        ->and($guard->isAcceptableForRegistration('http://localhost/cb'))->toBeTrue()
        ->and($guard->isAcceptableForRegistration('http://[::1]/cb'))->toBeTrue();
});

it('refuses redirect hosts with embedded IPv4 in every URI check', function (string $host): void {
    config()->set('mcp.custom_schemes', ['cursor']);
    $guard = new RedirectUriGuard;
    $redirect = 'http://'.$host.':8080/cb';

    expect($guard->isAcceptableForRegistration($redirect))->toBeFalse()
        ->and($guard->isAllowedForRegistration($redirect, ['http://127.0.0.1']))->toBeFalse()
        ->and($guard->isAcceptableForRegistration('https://'.$host.'/cb'))->toBeFalse()
        ->and($guard->isAcceptableForRegistration('cursor://'.$host.'/cb'))->toBeFalse()
        ->and($guard->isNativeRedirectUri($redirect))->toBeFalse()
        ->and($guard->isLoopbackRedirectUri($redirect))->toBeFalse()
        ->and($guard->displayHostOf($redirect))->toBe('')
        ->and($guard->hasBlockedRedirectHost([$redirect]))->toBeTrue()
        ->and(fn () => $guard->hostOf($redirect))->toThrow(InvalidArgumentException::class);
})->with('redirect hosts with embedded IPv4');

it('N8: leading-zero IPv4 octets are refused with a glibc-independent message', function (): void {
    $guard = new RedirectUriGuard;

    expect(fn () => $guard->normalizeHost('01.02.03.04'))
        ->toThrow(InvalidArgumentException::class, 'Leading-zero IPv4 octets are not allowed.')
        ->and($guard->isAcceptableForRegistration('https://01.02.03.04/cb'))->toBeFalse()
        ->and($guard->isAcceptableForRegistration('https://1.02.3.4/cb'))->toBeFalse();
});

it('treats a stored client with an unparseable redirect URI as blocked', function (string $uri): void {
    $guard = new RedirectUriGuard(new BlockedHostCatalog(['evil.com']));

    expect($guard->isAcceptableForRegistration($uri))->toBeFalse()
        ->and($guard->clientHasBlockedRedirectHost(
            tap(new Client, static function (Client $client) use ($uri): void {
                $client->setRawAttributes([
                    'redirect_uris' => json_encode([$uri], JSON_THROW_ON_ERROR),
                ]);
            }),
        ))->toBeTrue();
})->with([
    'userinfo' => 'https://evil.com@good.example/cb',
    'loopback with a root dot' => 'http://localhost.:8080/cb',
    'loopback with a leading-zero port' => 'http://localhost:08080/cb',
]);

it('refuses raw spaces and default-ignorable characters in URI paths and queries', function (string $character): void {
    $guard = new RedirectUriGuard;

    expect($guard->isAcceptableForRegistration("https://app.example/call{$character}back"))->toBeFalse()
        ->and($guard->isAcceptableForRegistration("https://app.example/callback?value=a{$character}b"))->toBeFalse();
})->with([
    'nonbreaking space' => "\u{00A0}",
    'en quad' => "\u{2000}",
    'hair space' => "\u{200A}",
    'ideographic space' => "\u{3000}",
    'braille blank' => "\u{2800}",
    'combining grapheme joiner' => "\u{034F}",
    'reserved default-ignorable code point' => "\u{2065}",
    'supplementary variation selector' => "\u{E0100}",
]);

it('registration applies the canonical redirect policy', function (string $uri, bool $isAccepted): void {
    config()->set('mcp.custom_schemes', ['cursor']);
    $guard = new RedirectUriGuard;

    expect($guard->isAcceptableForRegistration($uri))->toBe($isAccepted);
})->with([
    'https ok' => ['https://app.example/cb', true],
    'DNS root dot' => ['https://app.example./cb', true],
    'international path' => ["https://app.example/caf\u{00E9}", true],
    'percent-encoded path' => ['https://app.example/cb%20test', true],
    'port-like text in path and query' => ['https://app.example/cb:080?value=:080', true],
    'https IPv4' => ['https://192.0.2.1/cb', true],
    'https IPv6' => ['https://[2001:db8::1]/cb', true],
    'http loopback' => ['http://127.0.0.1/cb', true],
    'minimum port' => ['http://localhost:1/cb', true],
    'maximum port' => ['http://[::1]:65535/cb', true],
    'zero port' => ['http://localhost:0/cb', false],
    'leading-zero port' => ['http://[::1]:08080/cb', false],
    'first out-of-range port' => ['http://[::1]:65536/cb', false],
    'IPv4 loopback with root dot' => ['http://127.0.0.1.:8080/cb', false],
    'localhost with root dot' => ['http://localhost.:8080/cb', false],
    'repeated DNS root dots' => ['https://app.example../cb', false],
    'variation selector' => ["https://app.example/cb\u{FE0F}", false],
    'line separator' => ["https://app.example/cb\u{2028}", false],
    'C1 control' => ["https://app.example/cb\u{0085}", false],
    'invalid UTF-8' => ["https://app.example/cb\xFF", false],
    'http non-loopback' => ['http://evil.example/cb', false],
    'fragment' => ['https://app.example/cb#x', false],
    'backslash' => ['https://evil.com\\@good.example/cb', false],
    'userinfo' => ['https://evil.com@good.example/cb', false],
    'hostless' => ['https:///evil.com/cb', false],
    'leading zero' => ['https://01.02.03.04/cb', false],
    'cursor opaque' => ['cursor:opaque', true],
    'unknown opaque' => ['other:opaque', false],
]);
