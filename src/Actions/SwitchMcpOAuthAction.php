<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\ConnectionInterface;
use Qiick\McpOAuth\Contracts\AdminSwitchContract;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Events\McpOAuthDisabledEvent;
use Qiick\McpOAuth\Events\McpOAuthEnabledEvent;
use Qiick\McpOAuth\Exceptions\McpOAuthCannotBeEnabledException;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Services\OAuthSchemaService;

/**
 * An admin flips the product's OAuth switch. The product owns
 * the store behind {@see AdminSwitchContract} and writes it through `$persist`; the
 * package owns the rules around it:
 *
 * - switching on is refused, with a reason to show, while OAuth could not
 *   serve: the admin switch is unbound, the product MCP flag
 *   off, Passport keys missing or not one usable pair, APP_URL not a
 *   valid issuer, or the OAuth routes not served by the package alone at
 *   the origin ({@see McpOAuthRoutes::servingProblems()}), or the schema
 *   check failing;
 * - switching off is always allowed and leaves grants, clients and blocked
 *   hosts in place: it suspends, it does not revoke, so tokens work again
 *   once switched back on (block a client or run mcp-oauth:revoke-cimd-clients
 *   to end them);
 * - either way the audit entry is recorded first, then the store written,
 *   in one transaction ({@see AuditLoggerContract}: a failing sink leaves the store
 *   untouched), and {@see McpOAuthEnabledEvent} or {@see McpOAuthDisabledEvent} is
 *   dispatched, with the actor, after the commit.
 *
 * @api
 */
final class SwitchMcpOAuthAction
{
    public function __construct(
        private readonly McpOAuthServer $mcpOAuthServer,
        private readonly Dispatcher $events,
        private readonly AuditLoggerContract $auditLogger,
        private readonly ConnectionInterface $database,
        private readonly OAuthSchemaService $schema,
    ) {}

    /**
     * @param  Closure(bool): void  $persist  writes the product's switch store
     *
     * @throws McpOAuthCannotBeEnabledException
     */
    public function execute(bool $isEnabled, ?Authenticatable $actor, Closure $persist): void
    {
        if ($isEnabled) {
            $this->assertCanServe();
        }

        $this->database->transaction(function () use ($isEnabled, $actor, $persist): void {
            $this->auditLogger->record($isEnabled ? 'mcp_oauth_enabled' : 'mcp_oauth_disabled', $actor, null, []);
            $persist($isEnabled);
        });

        $actorIdentifier = $actor === null ? null : PassportUserIdentifier::pseudonym(PassportUserIdentifier::of($actor));
        $this->events->dispatch($isEnabled ? new McpOAuthEnabledEvent($actorIdentifier) : new McpOAuthDisabledEvent($actorIdentifier));
    }

    /**
     * @throws McpOAuthCannotBeEnabledException
     */
    private function assertCanServe(): void
    {
        if (! $this->mcpOAuthServer->isProductMcpEnabled()) {
            throw new McpOAuthCannotBeEnabledException('OAuth cannot be switched on while the product MCP flag (mcp-oauth.mcp_enabled) is off.');
        }

        if ($this->mcpOAuthServer->adminSwitchState() === 'unbound (off)') {
            throw new McpOAuthCannotBeEnabledException('Bind AdminSwitchContract before enabling OAuth.');
        }

        if (! $this->mcpOAuthServer->hasAbsoluteIssuer()) {
            throw new McpOAuthCannotBeEnabledException('APP_URL must be an HTTPS origin. HTTP is allowed only on localhost, 127.0.0.1 or [::1].');
        }

        if (! $this->mcpOAuthServer->hasPassportKeys()) {
            throw new McpOAuthCannotBeEnabledException('OAuth cannot be switched on while the Passport keys are missing: run mcp-oauth:check.');
        }

        if (! $this->mcpOAuthServer->hasUsablePassportKeyPair()) {
            throw new McpOAuthCannotBeEnabledException('OAuth cannot be switched on: the Passport keys are not a usable matching pair.');
        }

        // The same route checks mcp-oauth:check reports.
        $servingProblems = McpOAuthRoutes::servingProblems();

        if ($servingProblems !== []) {
            throw new McpOAuthCannotBeEnabledException('OAuth cannot be switched on until McpOAuthRoutes::register() alone serves the OAuth routes at the origin: '.implode('; ', $servingProblems).'.');
        }

        // The schema check mcp-oauth:check reports, so switching on never leads to a 500.
        if ($this->schema->problems(true, null) !== []) {
            throw new McpOAuthCannotBeEnabledException('OAuth cannot be switched on until the OAuth schema check passes: run the package migrations and mcp-oauth:check.');
        }
    }
}
