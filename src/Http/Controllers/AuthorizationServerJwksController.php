<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Qiick\McpOAuth\Data\ManagedSigningKeysData;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Services\ManagedSigningKeysService;

/**
 * Publishes current and overlapping public verification keys without serving private material.
 *
 * @internal
 */
final class AuthorizationServerJwksController
{
    public function __invoke(McpOAuthServer $server, ManagedSigningKeysService $keys): JsonResponse
    {
        abort_unless($server->passportKeySource() === 'managed', 404);

        return new JsonResponse(['keys' => array_map(ManagedSigningKeysData::jwk(...), $keys->publicKeys())]);
    }
}
