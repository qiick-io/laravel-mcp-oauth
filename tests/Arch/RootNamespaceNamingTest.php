<?php

declare(strict_types=1);

/*
 * The shared NamingArchitectureTest checks role suffixes only inside the role
 * sub-namespaces (Services, Actions, ...). A class in the root namespace is
 * outside it, so without this test a new root class could take any name and
 * silently join the frozen 1.x surface. Every root class either ends with a
 * fleet role suffix or is listed in naming-architecture.php (`rootDesignNames`).
 */

/** The role suffixes of the fleet naming rules (docs/agents/code.md, "Role suffixes"). */
const FLEET_ROLE_SUFFIXES = [
    'Controller', 'Request', 'Resource', 'Response', 'Middleware', 'Action', 'Service', 'Data', 'Enum', 'Policy', 'Job',
    'Command', 'Event', 'Listener', 'Notification', 'Observer', 'Rule', 'Exception', 'Builder', 'Contract', 'Trait',
];

/**
 * @return array<string, string> FQCN of every root class without a fleet role suffix => its source
 */
function unsuffixedRootClasses(string $namespace): array
{
    $classes = [];

    foreach ((array) glob(dirname(__DIR__, 2).'/src/*.php') as $sourceFile) {
        $shortName = basename((string) $sourceFile, '.php');

        if (preg_match('/('.implode('|', FLEET_ROLE_SUFFIXES).')$/', $shortName) !== 1) {
            $classes["{$namespace}\\{$shortName}"] = (string) file_get_contents((string) $sourceFile);
        }
    }

    ksort($classes);

    return $classes;
}

it('lists every root class without a role suffix, as frozen @api or as @internal', function (): void {
    /** @var array{namespace: string, rootDesignNames: array{frozen: list<string>, internal: list<string>}} $namingArchitecture */
    $namingArchitecture = require __DIR__.'/naming-architecture.php';
    $designNames = $namingArchitecture['rootDesignNames'];
    $unsuffixed = unsuffixedRootClasses($namingArchitecture['namespace']);
    $listed = [...$designNames['frozen'], ...$designNames['internal']];
    sort($listed);

    // Both ways: an unlisted class fails, and so does a stale entry.
    expect(array_keys($unsuffixed))->toBe($listed);

    // A frozen name is public API; a class that is not belongs under `internal`.
    foreach ($unsuffixed as $class => $source) {
        $isInternalClass = preg_match('/^ \* @internal\b[^\n]*\n(?: \*[^\n]*\n)* \*\/\n(?:#\[[^\n]*\]\n)*(?:final |abstract )?(?:readonly )?class /m', $source) === 1;

        expect($isInternalClass)->toBe(in_array($class, $designNames['internal'], true), $class);
    }
});

/*
 * A public class in a sub-namespace that is not a fleet role is outside both
 * tests, so it ends with a role suffix or is a recorded exception (ADR 0012).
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

        $isPublic = preg_match('/^(?:\/\*\*| \*)[^\n]*@api\b/m', (string) file_get_contents($sourceFile->getPathname())) === 1;

        if ($isPublic && preg_match('/('.implode('|', [...FLEET_ROLE_SUFFIXES, 'ServiceProvider']).')\.php$/', $relativePath) !== 1) {
            $unsuffixed[] = $namingArchitecture['namespace'].'\\'.str_replace('/', '\\', substr($relativePath, 0, -4));
        }
    }

    sort($unsuffixed);

    // Both ways: a new unsuffixed public class fails, and so does a stale entry.
    expect($unsuffixed)->toBe($namingArchitecture['publicDesignNames']);
});
