---
name: qiick-mcp-oauth-add-resource
description: Register an additional OAuth protected resource with Qiick Laravel MCP OAuth.
---

# Register an additional OAuth protected resource

1. Choose an exact canonical URL under `APP_URL`, a wire scope unique to that audience and the allowed server-assigned client classes.
2. Pass a `\Qiick\McpOAuth\Data\ProtectedResourceDefinitionData` to `\Qiick\McpOAuth\McpOAuthServer::registerResource()` before registering OAuth routes or resolving Passport's authorization server.
3. Persist `ConsentDecisionData::resourceScopes` unchanged in the product grant store and return it in `GrantRecordData::resourceScopes` on reads. The token exchange takes one resource per request.
4. For the protected endpoint, call `\Qiick\McpOAuth\AccessTokenAuthenticator::authenticate($request, $identifier, $operation)` with the registered identifier and an operation chosen by the server.
5. Test discovery, an approved audience and scope, and denial for the wrong audience or an unapproved client class.
