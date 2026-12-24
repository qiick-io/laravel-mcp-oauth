import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

/** Lists mutation paths without building the Composer test suite. */
function inventory(overrides = {}, workingDirectory = process.cwd()) {
    return spawnSync('bash', ['scripts/mutate-per-class.sh'], {
        cwd: workingDirectory,
        encoding: 'utf8',
        env: {
            ...process.env,
            MUTATE_LIST: '1',
            MUTATE_SCOPE: 'changed',
            MUTATE_CLASSES: '[]',
            MUTATE_SHARD: undefined,
            MUTATE_SHARDS: undefined,
            MUTATE_PARALLEL: undefined,
            ...overrides,
        },
    });
}

test('selects executable source outside the former curated list', () => {
    const result = inventory({
        MUTATE_CLASSES: JSON.stringify([
            'src/Erasure/McpOAuthEraser.php',
            'src/Testing/FakeGrantStore.php',
            'src/Contracts/GrantStoreContract.php',
        ]),
    });

    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.stdout.trim().split('\n'), [
        'src/Erasure/McpOAuthEraser.php',
        'src/Testing/FakeGrantStore.php',
    ]);
});

test('rejects a malformed path rather than passing an empty selection', () => {
    const result = inventory({ MUTATE_CLASSES: '["./src/McpOAuthServer.php"]' });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /source paths/);
});

test('rejects partial shard settings', () => {
    for (const shardSettings of [{ MUTATE_SHARDS: '20' }, { MUTATE_SHARD: '1' }]) {
        const result = inventory({ MUTATE_SCOPE: 'all', ...shardSettings });
        assert.notEqual(result.status, 0);
        assert.match(result.stderr, /Set both MUTATE_SHARD and MUTATE_SHARDS/);
    }
});

test('passes each source file to Pest once, in parallel when asked', (context) => {
    const fixture = mkdtempSync(join(tmpdir(), 'mcp-oauth-mutation-run-'));
    context.after(() => rmSync(fixture, { recursive: true, force: true }));
    mkdirSync(join(fixture, 'scripts'));
    mkdirSync(join(fixture, 'src'));
    cpSync('scripts/mutate-per-class.sh', join(fixture, 'scripts/mutate-per-class.sh'));
    writeFileSync(join(fixture, 'src', 'SampleAction.php'), '<?php\nfinal class SampleAction {}\n');
    // Stands in for the wrapper, whose own rules MutantRunGuardTest covers.
    writeFileSync(join(fixture, 'scripts', 'pest-mutate.sh'), [
        '[[ "$1" != --baseline ]] || exit 0',
        'printf "%s\\n" "$@"',
        'exit "${TEST_EXIT_CODE:-0}"',
        '',
    ].join('\n'));
    const expectedArguments = [
        '--mutate',
        '--min=95',
        '--path=src/SampleAction.php',
        '--ignore-min-score-on-zero-mutations',
    ];

    for (const { parallel, exitCode, expected } of [
        { parallel: undefined, exitCode: '0', expected: expectedArguments },
        { parallel: '1', exitCode: '0', expected: [...expectedArguments, '--parallel'] },
        { parallel: '1', exitCode: '1', expected: [...expectedArguments, '--parallel'] },
    ]) {
        const result = inventory({
            MUTATE_LIST: undefined,
            MUTATE_MIN: undefined,
            MUTATE_PARALLEL: parallel,
            MUTATE_CLASSES: '["src/SampleAction.php"]',
            TEST_EXIT_CODE: exitCode,
        }, fixture);

        assert.equal(result.status, Number(exitCode), result.stderr);
        assert.deepEqual(result.stdout.split('\n').filter((line) => line.startsWith('--')), expected);
    }
});

test('isolates slow paths and preserves the full mutation inventory', (context) => {
    const fixture = mkdtempSync(join(tmpdir(), 'mcp-oauth-mutation-inventory-'));
    context.after(() => rmSync(fixture, { recursive: true, force: true }));
    mkdirSync(join(fixture, 'scripts'));
    mkdirSync(join(fixture, 'src', 'Services'), { recursive: true });
    mkdirSync(join(fixture, 'src', 'Laravel'), { recursive: true });
    mkdirSync(join(fixture, 'src', 'Http', 'Middleware'), { recursive: true });
    cpSync('scripts/mutate-per-class.sh', join(fixture, 'scripts/mutate-per-class.sh'));
    const sources = [
        'McpOAuthServer',
        'RedirectUriGuard',
        'McpOAuthRoutes',
        'Laravel/McpOAuthServiceProvider',
        'Services/ClientMetadataRegistryService',
        'Services/ConsentPageService',
        'Http/Middleware/ValidateAuthorizationRequestMiddleware',
        'Http/Middleware/ValidateTokenRequestMiddleware',
        'Services/ResourceIndicatorsService',
        'SampleAction',
        'AnotherAction',
    ];
    for (const name of sources) {
        writeFileSync(join(fixture, 'src', name + '.php'), '<?php\nfinal class ' + name.split('/').pop() + ' {}\n');
    }

    // A probe stub also keeps this test quick if list mode is accidentally removed.
    mkdirSync(join(fixture, 'vendor', 'bin'), { recursive: true });
    writeFileSync(join(fixture, 'vendor', 'bin', 'pest'), '#!/usr/bin/env bash\nexit 2\n', { mode: 0o700 });
    const full = inventory({ MUTATE_SCOPE: 'all' }, fixture);
    assert.equal(full.status, 0, full.stderr);
    const shards = Array.from({ length: 12 }, (_, index) => {
        const result = inventory({ MUTATE_SCOPE: 'all', MUTATE_SHARD: String(index + 1), MUTATE_SHARDS: '12' }, fixture);
        assert.equal(result.status, 0, result.stderr);
        return result.stdout.trim().split('\n');
    });
    assert.deepEqual(shards[5], ['src/Services/ClientMetadataRegistryService.php']);
    assert.deepEqual(shards[6], ['src/Services/ConsentPageService.php']);
    assert.deepEqual(shards[7], ['src/Http/Middleware/ValidateAuthorizationRequestMiddleware.php']);
    assert.deepEqual(shards[8], ['src/Http/Middleware/ValidateTokenRequestMiddleware.php']);
    assert.deepEqual(shards[9], ['src/Services/ResourceIndicatorsService.php']);
    const entries = shards.flat();
    // The provider runs in two jobs that split the default mutators between them.
    assert.deepEqual(entries.filter((entry) => entry.startsWith('src/Laravel/McpOAuthServiceProvider.php')), [
        'src/Laravel/McpOAuthServiceProvider.php|--mutator=SetRemoval,SetReturn,SetArray',
        'src/Laravel/McpOAuthServiceProvider.php|--except=SetRemoval,SetReturn,SetArray',
    ]);
    assert.equal(entries.length, sources.length + 1);
    assert.deepEqual([...new Set(entries.map((entry) => entry.split('|')[0]))].sort(), full.stdout.trim().split('\n').sort());
});
