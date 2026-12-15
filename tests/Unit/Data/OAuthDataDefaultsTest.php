<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Qiick\McpOAuth\Data\ClientInfoData;
use Qiick\McpOAuth\Data\ConsentOptionData;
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

    expect($page->isInstallationPairing)->toBeFalse()
        ->and($page->isApprovalStepUpRequired)->toBeFalse();
});

it('extracts sensitive consent scopes in canonical order', function (): void {
    $options = new ConsentOptionsData([
        new ConsentOptionData('z:write', 'Write Z', true, isSensitive: true),
        new ConsentOptionData('z:read', 'Read Z', true),
        new ConsentOptionData('a:write', 'Write A', true, isSensitive: true),
    ], [], [], false, true);

    expect($options->sensitiveScopes())->toBe(['a:write', 'z:write']);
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
