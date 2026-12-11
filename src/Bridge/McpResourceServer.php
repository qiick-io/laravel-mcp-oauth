<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use League\OAuth2\Server\ResourceServer;

/**
 * The resource server of `/mcp` and the revocation endpoint. Passport's own
 * ResourceServer refuses MCP tokens (PassportBearerValidator), so the package
 * verifies them with this one.
 *
 * @internal
 */
final class McpResourceServer extends ResourceServer {}
