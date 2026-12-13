<?php

declare(strict_types=1);

use Illuminate\Config\Repository;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Exceptions\InvalidMcpOAuthConfigException;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Testing\FakeAdminSwitch;

function mutationServer(
    bool $adminEnabled = true,
    mixed $mcpEnabled = true,
    bool $skipUnixKeyModes = false,
): McpOAuthServer {
    config()->set('mcp-oauth.mcp_enabled', $mcpEnabled);
    config()->set('app.url', 'https://mcp-oauth.test');

    return new McpOAuthServer(config(), new FakeAdminSwitch($adminEnabled), $skipUnixKeyModes);
}

it('freezes the wire grant and challenge constants', function (): void {
    expect(McpOAuthServer::supportedGrantTypes())->toBe(['authorization_code', 'refresh_token'])
        ->and(McpOAuthServer::supportedGrantTypes())->toHaveCount(2)
        ->and(McpOAuthServer::supportedCodeChallengeMethods())->toBe(['S256'])
        ->and(McpOAuthServer::supportedCodeChallengeMethods())->toHaveCount(1)
        ->and(McpOAuthServer::supportedGrantTypes()[0])->toBe('authorization_code')
        ->and(McpOAuthServer::supportedGrantTypes()[1])->toBe('refresh_token')
        ->and(McpOAuthServer::supportedCodeChallengeMethods()[0])->toBe('S256')
        ->and(array_keys(mutationServer()->scopeDescriptions()))->toBe(['mcp:use']);
});

it('keeps OAuth off while a removed MCP_OAUTH_ENABLED is left at anything but true, whatever the admin setting says', function (mixed $legacyValue): void {
    config()->set('mcp-oauth.enabled', $legacyValue);
    config()->set('mcp-oauth.mcp_enabled', true);
    config()->set('app.url', 'https://mcp-oauth.test');

    expect((new McpOAuthServer(config(), new FakeAdminSwitch(true)))->isEnabled())->toBeFalse()
        ->and((new McpOAuthServer(config()))->isEnabled())->toBeFalse()
        ->and((new McpOAuthServer(config()))->hasLegacyOffSwitch('enabled'))->toBeTrue();
})->with([false, '0', 'false', 'off', 'no', '', 'typo', 0]);

it('ignores a removed MCP_OAUTH_ENABLED left at true or unset: the admin setting alone switches OAuth', function (mixed $legacyValue): void {
    config()->set('mcp-oauth.enabled', $legacyValue);
    config()->set('mcp-oauth.mcp_enabled', true);
    config()->set('app.url', 'https://mcp-oauth.test');

    expect((new McpOAuthServer(config(), new FakeAdminSwitch(true)))->isEnabled())->toBeTrue()
        ->and((new McpOAuthServer(config(), new FakeAdminSwitch(false)))->isEnabled())->toBeFalse()
        ->and((new McpOAuthServer(config()))->hasLegacyOffSwitch('enabled'))->toBeFalse();
})->with([true, 'true', 'on', '1', null]);

it('parses the product flag instead of casting it: off, no and false strings are off', function (mixed $flagValue, bool $isEnabled): void {
    config()->set('product.mcp', $flagValue);
    config()->set('app.url', 'https://mcp-oauth.test');
    config()->set('mcp-oauth.mcp_enabled', 'product.mcp');
    $fromKey = (new McpOAuthServer(config(), new FakeAdminSwitch(true)))->isEnabled();
    config()->set('mcp-oauth.mcp_enabled', static fn (): mixed => $flagValue);

    expect($fromKey)->toBe($isEnabled)
        ->and((new McpOAuthServer(config(), new FakeAdminSwitch(true)))->isEnabled())->toBe($isEnabled);
})->with([
    'off' => ['off', false],
    'no' => ['no', false],
    'false string' => ['false', false],
    'zero string' => ['0', false],
    'typo' => ['enabled', false],
    'array' => [['on'], false],
    'on' => ['on', true],
    'yes' => ['yes', true],
    'true string' => ['true', true],
    'one' => [1, true],
    'true' => [true, true],
]);

it('reports the admin setting state, an unbound switch as on, and the product flag as the wiring marker', function (): void {
    config()->set('mcp-oauth.mcp_enabled', true);
    config()->set('app.url', 'https://mcp-oauth.test');
    $unbound = new McpOAuthServer(config());

    expect($unbound->adminSwitchState())->toBe('unbound (on)')
        ->and($unbound->isEnabled())->toBeTrue()
        ->and($unbound->hasProductMcpFlag())->toBeTrue()
        ->and(mutationServer(mcpEnabled: false)->hasProductMcpFlag())->toBeTrue()
        ->and(mutationServer(mcpEnabled: null)->hasProductMcpFlag())->toBeFalse()
        ->and(mutationServer()->adminSwitchState())->toBe('on')
        ->and(mutationServer(adminEnabled: false)->adminSwitchState())->toBe('off')
        ->and((new McpOAuthServer(config(), new FakeAdminSwitch(true, throwsOnRead: true)))->adminSwitchState())->toBe('unreadable');
});

it('requires both env PEMs to be non-empty strings', function (): void {
    config()->set('passport.private_key', '');
    config()->set('passport.public_key', "-----BEGIN PUBLIC KEY-----\nb\n-----END PUBLIC KEY-----");
    expect(mutationServer()->hasPassportKeys())->toBeFalse();

    config()->set('passport.private_key', "-----BEGIN RSA PRIVATE KEY-----\na\n-----END RSA PRIVATE KEY-----");
    config()->set('passport.public_key', '');
    expect(mutationServer()->hasPassportKeys())->toBeFalse();

    config()->set('passport.private_key', "-----BEGIN RSA PRIVATE KEY-----\na\n-----END RSA PRIVATE KEY-----");
    config()->set('passport.public_key', "-----BEGIN PUBLIC KEY-----\nb\n-----END PUBLIC KEY-----");
    expect(mutationServer()->hasPassportKeys())->toBeTrue();
});

it('does not fall through to key files when only one env PEM is set', function (): void {
    $privatePath = Passport::keyPath('oauth-private.key');
    $publicPath = Passport::keyPath('oauth-public.key');
    @mkdir(dirname($privatePath), 0777, true);
    @chmod($privatePath, 0600);
    @chmod($publicPath, 0600);
    file_put_contents($privatePath, 'private');
    file_put_contents($publicPath, 'public');
    chmod($privatePath, 0600);
    chmod($publicPath, 0600);

    try {
        config()->set('passport.private_key', "-----BEGIN RSA PRIVATE KEY-----\na\n-----END RSA PRIVATE KEY-----");
        config()->set('passport.public_key', '');
        expect(mutationServer()->hasPassportKeys())->toBeFalse();

        config()->set('passport.private_key', '');
        config()->set('passport.public_key', "-----BEGIN PUBLIC KEY-----\nb\n-----END PUBLIC KEY-----");
        expect(mutationServer()->hasPassportKeys())->toBeFalse();
    } finally {
        @chmod($privatePath, 0600);
        @chmod($publicPath, 0600);
        @unlink($privatePath);
        @unlink($publicPath);
        config()->set('passport.private_key', null);
        config()->set('passport.public_key', null);
    }
});

it('requires both key files to be usable together', function (): void {
    config()->set('passport.private_key', null);
    config()->set('passport.public_key', null);

    $privatePath = Passport::keyPath('oauth-private.key');
    $publicPath = Passport::keyPath('oauth-public.key');
    @mkdir(dirname($privatePath), 0777, true);
    @chmod($privatePath, 0600);
    @chmod($publicPath, 0600);
    file_put_contents($privatePath, 'private');
    file_put_contents($publicPath, 'public');
    chmod($privatePath, 0600);
    chmod($publicPath, 0644);

    try {
        expect(mutationServer()->hasPassportKeys())->toBeFalse();
    } finally {
        @chmod($privatePath, 0600);
        @chmod($publicPath, 0600);
        @unlink($privatePath);
        @unlink($publicPath);
    }
});

it('treats a missing key file as unusable', function (): void {
    config()->set('passport.private_key', null);
    config()->set('passport.public_key', null);

    $privatePath = Passport::keyPath('oauth-private.key');
    $publicPath = Passport::keyPath('oauth-public.key');
    @chmod($privatePath, 0600);
    @chmod($publicPath, 0600);
    @unlink($privatePath);
    @unlink($publicPath);

    expect(mutationServer()->hasPassportKeys())->toBeFalse();
});

it('accepts every allowed unix mode including 400', function (int $mode): void {
    config()->set('passport.private_key', null);
    config()->set('passport.public_key', null);

    $privatePath = Passport::keyPath('oauth-private.key');
    $publicPath = Passport::keyPath('oauth-public.key');
    @mkdir(dirname($privatePath), 0777, true);
    @chmod($privatePath, 0600);
    @chmod($publicPath, 0600);
    file_put_contents($privatePath, 'private');
    file_put_contents($publicPath, 'public');
    chmod($privatePath, $mode);
    chmod($publicPath, $mode);

    try {
        expect(mutationServer()->hasPassportKeys())->toBeTrue();
    } finally {
        @chmod($privatePath, 0600);
        @chmod($publicPath, 0600);
        @unlink($privatePath);
        @unlink($publicPath);
    }
})->with([
    '400' => [0400],
    '440' => [0440],
    '600' => [0600],
    '640' => [0640],
    '660' => [0660],
]);

it('skips unix mode checks when constructed for Windows', function (): void {
    config()->set('passport.private_key', null);
    config()->set('passport.public_key', null);

    $privatePath = Passport::keyPath('oauth-private.key');
    $publicPath = Passport::keyPath('oauth-public.key');
    @mkdir(dirname($privatePath), 0777, true);
    @chmod($privatePath, 0600);
    @chmod($publicPath, 0600);
    file_put_contents($privatePath, 'private');
    file_put_contents($publicPath, 'public');
    chmod($privatePath, 0644);
    chmod($publicPath, 0644);

    try {
        expect(mutationServer(skipUnixKeyModes: true)->hasPassportKeys())->toBeTrue()
            ->and(mutationServer(skipUnixKeyModes: false)->hasPassportKeys())->toBeFalse();
    } finally {
        @chmod($privatePath, 0600);
        @chmod($publicPath, 0600);
        @unlink($privatePath);
        @unlink($publicPath);
    }
});

it('refuses near-allowlist unix modes such as 0601 that a wrong 0777 mask could accept', function (): void {
    config()->set('passport.private_key', null);
    config()->set('passport.public_key', null);

    $privatePath = Passport::keyPath('oauth-private.key');
    $publicPath = Passport::keyPath('oauth-public.key');
    @mkdir(dirname($privatePath), 0777, true);
    @chmod($privatePath, 0600);
    @chmod($publicPath, 0600);
    file_put_contents($privatePath, 'private');
    file_put_contents($publicPath, 'public');
    chmod($privatePath, 0601);
    chmod($publicPath, 0601);

    try {
        expect(mutationServer(skipUnixKeyModes: false)->hasPassportKeys())->toBeFalse();
    } finally {
        @chmod($privatePath, 0600);
        @chmod($publicPath, 0600);
        @unlink($privatePath);
        @unlink($publicPath);
    }
});

it('trims trailing slashes from issuer and resource comparisons', function (): void {
    $server = mutationServer();
    config()->set('app.url', 'https://mcp-oauth.test/');

    expect($server->issuer())->toBe('https://mcp-oauth.test')
        ->and($server->acceptsResource('https://mcp-oauth.test/mcp/'))->toBeTrue()
        ->and($server->acceptsResource(null))->toBeFalse()
        ->and($server->acceptsResource(12))->toBeFalse();
});

it('falls back mcp_path when empty or non-string and strips leading slashes', function (): void {
    config()->set('mcp-oauth.mcp_path', '');
    expect(mutationServer()->resourceIdentifier())->toBe('https://mcp-oauth.test/mcp');

    config()->set('mcp-oauth.mcp_path', '/nested/mcp');
    expect(mutationServer()->resourceIdentifier())->toBe('https://mcp-oauth.test/nested/mcp')
        ->and(mutationServer()->protectedResourceMetadataUrl())->toBe(
            'https://mcp-oauth.test/.well-known/oauth-protected-resource/nested/mcp',
        );

    config()->set('mcp-oauth.mcp_path', 12);
    expect(mutationServer()->resourceIdentifier())->toBe('https://mcp-oauth.test/mcp');

    config()->set('mcp-oauth.mcp_path', 'mcp');
});

it('reads string integer TTLs and rejects non-positive values', function (): void {
    config()->set('mcp-oauth.access_token_ttl_minutes', '60');
    config()->set('mcp-oauth.refresh_token_ttl_days', '30');
    $strings = mutationServer();
    expect($strings->accessTokenLifetime()->format('%i'))->toBe('60')
        ->and($strings->refreshTokenLifetime()->format('%d'))->toBe('30');

    config()->set('mcp-oauth.access_token_ttl_minutes', 0);
    expect(fn () => mutationServer()->accessTokenLifetime())
        ->toThrow(InvalidMcpOAuthConfigException::class);

    config()->set('mcp-oauth.access_token_ttl_minutes', 60);
    config()->set('mcp-oauth.refresh_token_ttl_days', 30);
});

it('reads a product MCP flag config key with a false default when the key is missing', function (): void {
    $config = new Repository([
        'mcp-oauth' => [
            'mcp_enabled' => 'product.missing.flag',
        ],
        'app' => [
            'url' => 'https://mcp-oauth.test',
        ],
    ]);

    expect((new McpOAuthServer($config, new FakeAdminSwitch(true)))->isEnabled())->toBeFalse();
});

it('casts closure and config-key results through bool', function (): void {
    expect(mutationServer(mcpEnabled: static fn (): int => 0)->isEnabled())->toBeFalse()
        ->and(mutationServer(mcpEnabled: static fn (): int => 1)->isEnabled())->toBeTrue();

    // (bool) '0' === false in PHP; string "0" must not count as enabled.
    config()->set('product.flag', '0');
    expect(mutationServer(mcpEnabled: 'product.flag')->isEnabled())->toBeFalse();

    config()->set('product.flag', '1');
    expect(mutationServer(mcpEnabled: 'product.flag')->isEnabled())->toBeTrue();

    config()->set('product.flag', '');
    expect(mutationServer(mcpEnabled: 'product.flag')->isEnabled())->toBeFalse();
});

it('rejects an empty string mcp_enabled gate as unset', function (): void {
    expect(mutationServer(mcpEnabled: '')->isEnabled())->toBeFalse();
});

it('returns empty issuer when app.url is not a string', function (): void {
    $server = mutationServer();
    config()->set('app.url', null);

    expect($server->issuer())->toBe('');
});
