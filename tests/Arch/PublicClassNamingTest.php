<?php

declare(strict_types=1);

/*
 * RootNamespaceNamingTest guards the root namespace and the shared naming test
 * the role sub-namespaces. A public class in any other sub-namespace is outside
 * both, so here it ends with a role suffix or is a recorded exception (ADR 0012).
 */

it('gives every public class outside the root a role suffix or a recorded exception', function (): void {
    /** @var array{namespace: string, publicDesignNames: list<string>} $namingArchitecture */
    $namingArchitecture = require __DIR__.'/naming-architecture.php';
    $sourceDirectory = dirname(__DIR__, 2).'/src/';
    $unsuffixed = [];

    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($sourceDirectory, FilesystemIterator::SKIP_DOTS)) as $sourceFile) {
        $relativePath = substr($sourceFile->getPathname(), strlen($sourceDirectory));

        // Root classes have their own list, models are bare nouns, and a test double is named Fake<Contract>.
        if (! str_contains($relativePath, '/') || preg_match('#^(Models/|Testing/Fake)#', $relativePath) === 1) {
            continue;
        }

        $isPublic = preg_match('/^ \* @api\b/m', (string) file_get_contents($sourceFile->getPathname())) === 1;

        if ($isPublic && preg_match('/('.implode('|', [...FLEET_ROLE_SUFFIXES, 'ServiceProvider']).')\.php$/', $relativePath) !== 1) {
            $unsuffixed[] = $namingArchitecture['namespace'].'\\'.str_replace('/', '\\', substr($relativePath, 0, -4));
        }
    }

    sort($unsuffixed);

    // Both ways: a new unsuffixed public class fails, and so does a stale entry.
    expect($unsuffixed)->toBe($namingArchitecture['publicDesignNames']);
});
