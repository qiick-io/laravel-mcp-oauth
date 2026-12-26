<?php

declare(strict_types=1);

use Qiick\McpOAuth\Exceptions\InvalidMcpOAuthConfigException;
use Qiick\McpOAuth\Laravel\McpOAuthServiceProvider;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Tests\Support\TestUser;

it('fills missing keys in older published sections and keeps their overrides', function (): void {
    $shipped = require __DIR__.'/../../config/mcp-oauth.php';
    $published = $shipped;
    $published['cimd'] = ['max_document_bytes' => '2048'];
    $published['companion'] = ['grant_max_age_days' => '21'];
    $published['retention'] = [];
    $published['migrations'] = [];
    unset($published['bind_consent_to_browser']);
    config()->set('mcp-oauth', $published);

    $provider = new McpOAuthServiceProvider($this->app);
    $provider->register();
    $provider->boot();

    expect(config('mcp-oauth.cimd.consent_displays_metadata_document_host'))->toBeFalse()
        ->and(config('mcp-oauth.bind_consent_to_browser'))->toBeTrue()
        ->and(config('mcp-oauth.cimd.max_document_bytes'))->toBe('2048')
        ->and(config('mcp-oauth.cimd.timeout_seconds'))->toBe($shipped['cimd']['timeout_seconds'])
        ->and(config('mcp-oauth.cimd.cache_min_seconds'))->toBe($shipped['cimd']['cache_min_seconds'])
        ->and(config('mcp-oauth.cimd.cache_max_seconds'))->toBe($shipped['cimd']['cache_max_seconds'])
        ->and(config('mcp-oauth.companion.grant_max_age_days'))->toBe('21')
        ->and(config('mcp-oauth.companion.enabled'))->toBe($shipped['companion']['enabled'])
        ->and(config('mcp-oauth.retention.schedule'))->toBe($shipped['retention']['schedule'])
        ->and(config('mcp-oauth.migrations.load'))->toBe($shipped['migrations']['load'])
        ->and(config('mcp-oauth.migrations.client_organisation_trigger'))->toBeTrue();
});

it('rejects a present invalid section by name', function (string $section): void {
    $provider = new McpOAuthServiceProvider($this->app);
    config()->set($section, null);

    expect(function () use ($provider): void {
        $provider->register();
        $provider->boot();
    })->toThrow(InvalidMcpOAuthConfigException::class, $section);
})->with(['mcp-oauth', 'mcp-oauth.cimd', 'mcp-oauth.companion', 'mcp-oauth.retention', 'mcp-oauth.migrations']);

it('boots with retired published keys and keeps OAuth off until they are removed', function (string $key, mixed $value, array $arguments): void {
    $previousArguments = $_SERVER['argv'];
    $_SERVER['argv'] = $arguments;
    $cleanConfig = config('mcp-oauth');
    $this->bindEveryAdapter();
    $this->bindAdminSwitch();

    try {
        config()->set('mcp-oauth.'.$key, $value);
        config()->set('mcp-oauth.mcp_enabled', true);
        $provider = new McpOAuthServiceProvider($this->app);
        $provider->register();
        $provider->boot();

        $server = $this->app->make(McpOAuthServer::class);
        expect($server->hasProductMcpFlag())->toBeFalse()
            ->and($server->isEnabled())->toBeFalse();

        if ($arguments === ['artisan', 'config:show']) {
            $this->artisan('config:show', ['config' => 'mcp-oauth'])->assertSuccessful();
        }

        config()->set('mcp-oauth', $cleanConfig);
        config()->set('mcp-oauth.mcp_enabled', true);
        expect($server->isEnabled())->toBeTrue();
    } finally {
        $_SERVER['argv'] = $previousArguments;
    }
})->with(['enabled', 'cimd.enabled'])->with([true, false, null])->with([
    'ordinary boot' => [['public/index.php']],
    'maintenance boot' => [['artisan', 'config:show']],
]);

it('keeps OAuth off for a literal dotted key left in published config', function (): void {
    $this->bindAdminSwitch();
    config()->set('mcp-oauth', [...config('mcp-oauth'), 'cimd.enabled' => false, 'mcp_enabled' => true]);

    $provider = new McpOAuthServiceProvider($this->app);
    $provider->register();
    $provider->boot();

    expect($this->app->make(McpOAuthServer::class)->isEnabled())->toBeFalse();
});

it('rejects a present invalid boolean by name during boot', function (string $key): void {
    config()->set('mcp-oauth.'.$key, 'misspelled');

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())
        ->toThrow(InvalidMcpOAuthConfigException::class, $key);
})->with(['migrations.load', 'migrations.client_organisation_trigger', 'revocation_enabled', 'bind_consent_to_browser', 'retention.schedule', 'cimd.consent_displays_metadata_document_host', 'companion.enabled']);

it('normalizes supplied boolean switches and preserves product adapters', function (): void {
    $switches = [
        'companion.enabled' => ['0', false],
        'cimd.consent_displays_metadata_document_host' => ['yes', true],
        'revocation_enabled' => ['no', false],
        'bind_consent_to_browser' => ['yes', true],
        'retention.schedule' => ['on', true],
        'migrations.load' => ['false', false],
        'migrations.client_organisation_trigger' => ['false', false],
    ];
    $productGate = static fn (): bool => true;
    // A declared product flag wires the package, so boot requires the adapters.
    $this->bindEveryAdapter();
    config()->set('mcp-oauth.mcp_enabled', $productGate);
    config()->set('mcp-oauth.user_model', TestUser::class);

    foreach ($switches as $key => [$configuredValue]) {
        config()->set('mcp-oauth.'.$key, $configuredValue);
    }

    (new McpOAuthServiceProvider($this->app))->boot();

    foreach ($switches as $key => [, $expectedValue]) {
        expect(config('mcp-oauth.'.$key))->toBe($expectedValue);
    }

    expect(config('mcp-oauth.mcp_enabled'))->toBe($productGate)
        ->and(config('mcp-oauth.user_model'))->toBe(TestUser::class);
});

it('preserves the documented MCP resource fallback for a root or empty path', function (string $path): void {
    config()->set('mcp-oauth.mcp_path', $path);

    (new McpOAuthServiceProvider($this->app))->boot();

    $server = $this->app->make(McpOAuthServer::class);
    expect($server->resourceIdentifier())->toBe(rtrim(config('app.url'), '/').'/mcp');
})->with(['/', '']);

it('rejects invalid package values before boot completes', function (string $key, mixed $value): void {
    config()->set('mcp-oauth.'.$key, $value);

    expect(fn () => (new McpOAuthServiceProvider($this->app))->boot())
        ->toThrow(InvalidMcpOAuthConfigException::class, $key);
})->with([
    'empty switch' => ['revocation_enabled', ''],
    'whitespace-only switch' => ['revocation_enabled', ' '],
    'resource path' => ['mcp_path', '/?query=value'],
    'non-string resource path' => ['mcp_path', ['mcp']],
    'resource path with a backslash' => ['mcp_path', '/first\\second'],
    'resource path with a dot segment' => ['mcp_path', '../admin'],
    'resource path with an encoded dot segment' => ['mcp_path', 'ai/%2e%2E/mcp'],
    'product gate' => ['mcp_enabled', []],
    'blank product gate' => ['mcp_enabled', ' '],
    'chunk size' => ['host_block_chunk_size', 0],
    'binding column' => ['grant_binding_column', false],
    'user model' => ['user_model', stdClass::class],
    'blank subject provider' => ['subject_provider', ' '],
    'non-string subject provider' => ['subject_provider', ['users']],
    'spec revision' => ['spec_revision', 'invalid'],
    'impossible spec revision date' => ['spec_revision', '2026-02-29'],
]);
