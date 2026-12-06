<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Qiick\McpOAuth\Data\ClientInfoData;
use Qiick\McpOAuth\Data\ConsentOptionsData;
use Qiick\McpOAuth\Data\ConsentPageData;
use Qiick\McpOAuth\Data\ParsedRedirectUriData;
use Qiick\McpOAuth\Data\TokenResourceSelectionData;

it('defaults a client name to self-asserted and its callback to regular HTTPS', function (): void {
    $client = new ClientInfoData('client', 'Client', 'app.example', ['https://app.example/return']);

    expect($client->isNameSelfAsserted)->toBeTrue()
        ->and($client->isRedirectLoopback)->toBeFalse();
});

it('defaults consent to the regular authorization flow', function (): void {
    $page = new ConsentPageData([], 'pending-auth', new ConsentOptionsData([], [], [], false, true));

    expect($page->isInstallationPairing)->toBeFalse();
});

it('defaults the parsed redirect to no path and a DNS host', function (): void {
    $redirect = new ParsedRedirectUriData('https', 'app.example');

    expect($redirect->path)->toBe('')
        ->and($redirect->isIpv6Literal)->toBeFalse();
});

it('returns only a typed selection from the token request attributes', function (): void {
    $request = new Request;
    $request->attributes->set(TokenResourceSelectionData::REQUEST_ATTRIBUTE, ['identifier' => 'https://app.example/mcp']);

    expect(TokenResourceSelectionData::from($request))->toBeNull();
});
