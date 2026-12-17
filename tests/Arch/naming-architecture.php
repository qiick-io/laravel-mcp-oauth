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

    'ignoring' => [
        // Root @api services use design names (not Services\*Service): a
        // documented exception, frozen for 1.x (docs/adr/0011).
        'Services' => [
            'Qiick\McpOAuth\McpOAuthServer',
            'Qiick\McpOAuth\AccessTokenAuthenticator',
            'Qiick\McpOAuth\RedirectUriGuard',
            'Qiick\McpOAuth\ClientMetadataUriGuard',
            'Qiick\McpOAuth\ClientThrottleKey',
            'Qiick\McpOAuth\McpOAuthReadiness',
            'Qiick\McpOAuth\McpBearerTokenResponse',
            'Qiick\McpOAuth\McpOAuthRoutes',
        ],
    ],

    'suffixes' => [
        'Laravel' => 'ServiceProvider',
    ],

    'controllerPublicMethods' => [],
];
