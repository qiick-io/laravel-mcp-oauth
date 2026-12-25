<?php

declare(strict_types=1);

/**
 * This repo's settings for the shared `NamingArchitectureTest.php` (qiick standards).
 *
 * Written once by the sync, never overwritten or checked: it is this repo's own.
 * Package-only rules (no Foundation / parse_url / Signaculum in src/, @api surface)
 * are in `PackageArchitectureTest.php`.
 */
return [
    'namespace' => 'Qiick\McpOAuth',

    'ignoring' => [],

    // Root classes (src/*.php) without a fleet role suffix, read by
    // RootNamespaceNamingTest. The shared naming test only covers the role
    // sub-namespaces, so this list is the only guard for the root.
    'rootDesignNames' => [
        // @api design names kept for 1.x as a recorded exception (docs/adr/0011).
        'frozen' => [
            'Qiick\McpOAuth\AccessTokenAuthenticator',
            'Qiick\McpOAuth\ClientThrottleKey',
            'Qiick\McpOAuth\McpOAuthAdminRoutes',
            'Qiick\McpOAuth\McpOAuthReadiness',
            'Qiick\McpOAuth\McpOAuthRoutes',
            'Qiick\McpOAuth\McpOAuthServer',
            'Qiick\McpOAuth\McpOAuthSettingsRoutes',
            'Qiick\McpOAuth\RedirectUriGuard',
            'Qiick\McpOAuth\RetiredEnvironmentGuard',
        ],
        // @internal, so not frozen: may be renamed in any release.
        'internal' => [
            'Qiick\McpOAuth\ClientMetadataUriGuard',
        ],
    ],

    // @api classes in sub-namespaces that are not fleet roles, kept for 1.x as a
    // recorded exception (docs/adr/0012), read by RootNamespaceNamingTest.
    'publicDesignNames' => [
        'Qiick\McpOAuth\Bridge\FamilyRevokingRefreshTokenRepository',
        'Qiick\McpOAuth\Erasure\ErasureReport',
        'Qiick\McpOAuth\Erasure\McpOAuthEraser',
        'Qiick\McpOAuth\Export\McpOAuthExporter',
    ],

    'suffixes' => [
        'Laravel' => 'ServiceProvider',
    ],

    'controllerPublicMethods' => [],
];
