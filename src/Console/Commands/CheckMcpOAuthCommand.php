<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\QueryException;
use Qiick\McpOAuth\Internal\SubjectAttribution;
use Qiick\McpOAuth\McpOAuthReadiness;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Services\ClientMetadataRegistryService;

/**
 * `mcp-oauth:check`: reports whether OAuth is on, the issuer
 * and resource it advertises, where the Passport keys come from and whether
 * they are usable, any foreign `passport.*` route, and whether
 * the package alone serves its routes at the origin, the same check the
 * admin switch makes. It exits 1 beside a foreign Passport or laravel/mcp
 * OAuth route, when OAuth is on but not ready or not served, or when the
 * enabled Companion client has an unusable definition. It also counts
 * client metadata rows whose Passport client is gone (informational: the
 * hourly prune deletes them) and reports the optional client ownership trigger.
 *
 * The Passport key check comes from the same readiness probe products use.
 * The command supplements it with issuer, route and key source diagnostics.
 *
 * @internal
 */
final class CheckMcpOAuthCommand extends Command
{
    protected $signature = 'mcp-oauth:check';

    protected $description = 'Report whether MCP OAuth is on and ready';

    public function handle(
        McpOAuthServer $mcpOAuthServer,
        McpOAuthReadiness $readiness,
        ConfigRepository $config,
        ClientMetadataRegistryService $clientMetadata,
        SubjectAttribution $subjectAttribution,
    ): int {
        $checks = $readiness->checks();
        $isEnabled = $checks !== [];
        // Operators can inspect the key source and status before enabling OAuth.
        $hasUsableKeys = isset($checks['passport_keys'])
            ? $checks['passport_keys'] === 'ok'
            : $mcpOAuthServer->hasPassportKeys();
        // McpOAuthServer::hasPassportKeys() reads the env pair first, then the key files.
        $hasEnvKeys = self::isFilled($config->get('passport.private_key')) || self::isFilled($config->get('passport.public_key'));
        $foreignRouteNames = McpOAuthRoutes::foreignPassportRouteNames();
        $laravelMcpRouteNames = McpOAuthRoutes::laravelMcpOAuthRouteNames();
        $servingProblems = McpOAuthRoutes::servingProblems();

        $this->line('OAuth: '.($isEnabled ? 'on' : 'off'));
        $this->line('Issuer: '.$mcpOAuthServer->issuer());
        $this->line('Resource: '.$mcpOAuthServer->resourceIdentifier());
        $this->line('Passport keys: '.($hasEnvKeys ? 'env' : 'file').', '.($hasUsableKeys ? 'usable' : 'missing or unusable'));
        $this->line('Foreign Passport routes: '.($foreignRouteNames === [] ? 'none' : implode(', ', $foreignRouteNames)));
        $this->line('laravel/mcp OAuth routes: '.($laravelMcpRouteNames === [] ? 'none' : implode(', ', $laravelMcpRouteNames)));
        $this->line('Package routes: '.($servingProblems === [] ? 'served at the origin' : implode('; ', $servingProblems)));

        $this->line('Orphaned client metadata: '.self::orphanedMetadataReport());
        $this->line('Client organisation trigger: '.self::clientOrganisationTriggerReport());
        $this->reportSubjectAttribution($subjectAttribution);

        $companionProblems = $clientMetadata->companionConfigurationProblems();

        foreach ($companionProblems as $problem) {
            $this->warn($problem);
        }

        $isHealthy = $foreignRouteNames === [] && $laravelMcpRouteNames === [] && $companionProblems === []
            && (! $isEnabled || ($hasUsableKeys && $mcpOAuthServer->hasAbsoluteIssuer() && $servingProblems === []));

        return $isHealthy ? self::SUCCESS : self::FAILURE;
    }

    private static function clientOrganisationTriggerReport(): string
    {
        $metadata = new OAuthClientMetadata;

        try {
            $connection = $metadata->getConnection();
            $prefix = $connection->getTablePrefix();
            $sql = match ($connection->getDriverName()) {
                'sqlite' => "SELECT 1 FROM sqlite_schema WHERE type = 'trigger' AND tbl_name = ? AND name = ?",
                'mysql', 'mariadb' => 'SELECT 1 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = ? AND TRIGGER_NAME = ?',
                'pgsql' => 'SELECT 1 FROM pg_trigger WHERE tgrelid = to_regclass(quote_ident(?)) AND tgname = ? AND NOT tgisinternal',
                default => null,
            };

            if ($sql === null) {
                return 'unknown (unsupported database driver)';
            }

            $trigger = $connection->selectOne($sql, [$prefix.$metadata->getTable(), $prefix.OAuthClientMetadata::ORGANISATION_GUARD_TRIGGER], false);

            return $trigger === null ? 'not installed or not visible' : 'installed';
        } catch (QueryException $exception) {
            return "unknown (the query failed with SQLSTATE {$exception->getCode()})";
        }
    }

    /**
     * Informational only: a fresh or disabled install may not have migrated
     * the tables yet, and neither that nor a failing query (a permission, a
     * broken custom schema) may hide the rest of the report. The inventory
     * query itself decides: the catalog hides tables the database user may
     * not read, and views, so it cannot tell "missing" from "not visible".
     */
    private static function orphanedMetadataReport(): string
    {
        try {
            $orphanedMetadataCount = OAuthClientMetadata::orphaned()->count();
        } catch (QueryException $exception) {
            // MySQL and MariaDB 42S02, PostgreSQL 42P01; SQLite reports only HY000.
            $isTableMissing = in_array($exception->getCode(), ['42S02', '42P01'], true)
                || str_contains($exception->getMessage(), 'no such table');

            // The SQLSTATE only: the message can carry bound values.
            return $isTableMissing
                ? "unknown (an OAuth table is missing or not visible to this database user: SQLSTATE {$exception->getCode()})"
                : "unknown (the query failed with SQLSTATE {$exception->getCode()})";
        }

        return $orphanedMetadataCount === 0 ? '0' : "{$orphanedMetadataCount} (mcp-oauth:prune-unused-clients deletes them)";
    }

    /**
     * Informational, like the inventory: export and erasure refuse while a
     * Passport user key may name more than one person, and this says why and
     * how to fix it before an erasure request arrives.
     */
    private function reportSubjectAttribution(SubjectAttribution $subjectAttribution): void
    {
        try {
            $problems = $subjectAttribution->problems();
        } catch (QueryException $exception) {
            $this->line("Export and erasure: unknown (the query failed with SQLSTATE {$exception->getCode()})");

            return;
        }

        if ($problems === []) {
            $this->line("Export and erasure: ready for user provider [{$subjectAttribution->subjectProvider()}]");
            // No row records the provider a providerless client's tokens were issued under.
            $this->line('Note: before changing the user provider of providerless Passport clients, revoke or prune their existing tokens; export and erasure would attribute them to the new provider.');

            return;
        }

        $this->line('Export and erasure: refused, a user key may name more than one person');

        foreach ($problems as $problem) {
            $this->warn($problem);
        }
    }

    private static function isFilled(mixed $value): bool
    {
        return is_string($value) && $value !== '';
    }
}
