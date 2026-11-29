<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Qiick\McpOAuth\McpOAuthServer;

/**
 * RFC 8414 authorization server metadata (S13, S15). The document is built by
 * {@see McpOAuthServer::authorizationServerMetadata()}, so adopters read the
 * same members the endpoint serves.
 *
 * @internal
 */
final class AuthorizationServerMetadataController
{
    public function __invoke(McpOAuthServer $mcpOAuthServer): JsonResponse
    {
        return new JsonResponse($mcpOAuthServer->authorizationServerMetadata());
    }
}
