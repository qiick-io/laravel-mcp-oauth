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
