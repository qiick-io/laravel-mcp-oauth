<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Console\Commands;

use Carbon\Constants\UnitValue;
use Illuminate\Cache\ArrayStore;
use Illuminate\Console\Command;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use InvalidArgumentException;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Contracts\ClientMetadataDocumentFetcherContract;
use Qiick\McpOAuth\Exceptions\InvalidMcpOAuthConfigException;
use Qiick\McpOAuth\Internal\OutboundClientMetadataDocumentFetcher;
use Qiick\McpOAuth\Internal\SubjectAttribution;
use Qiick\McpOAuth\McpOAuthReadiness;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\RetiredEnvironmentGuard;
use Qiick\McpOAuth\Services\ClientMetadataRegistryService;
use Qiick\McpOAuth\Services\OAuthSchemaService;
use Symfony\Component\Console\Input\StringInput;

/**
 * `mcp-oauth:check`: reports whether OAuth is on, the issuer
 * and resource it advertises, where the Passport keys come from and whether
 * they are usable, any foreign `passport.*` route, and whether
 * the package alone serves its routes at the origin, the same check the
 * admin switch makes. It exits 1 beside a foreign Passport or laravel/mcp
 * OAuth route, when OAuth is on but not ready, not served or without a
 * session guard for consent, when Passport is told not to rotate refresh
 * tokens, or when the
 * enabled Companion client has an unusable definition. It also counts
 * client metadata rows whose Passport client is gone (informational: the
 * hourly prune deletes them) and fails when the installed package schema
 * differs from the schema required by this version.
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
        OAuthSchemaService $schema,
        Schedule $schedule,
    ): int {
        $checks = $readiness->checks();
        $isEnabled = $checks !== [];
        $hasValidIssuer = $mcpOAuthServer->hasAbsoluteIssuer();
        $keySource = $mcpOAuthServer->passportKeySource();
        $hasKeys = isset($checks['passport_keys'])
            ? $checks['passport_keys'] === 'ok'
            : $mcpOAuthServer->hasPassportKeys();
        $hasUsableKeys = $hasKeys && ($keySource === 'managed' || $mcpOAuthServer->hasUsablePassportKeyPair());
        $foreignRouteNames = McpOAuthRoutes::foreignPassportRouteNames();
        $laravelMcpRouteNames = McpOAuthRoutes::laravelMcpOAuthRouteNames();
        $servingProblems = McpOAuthRoutes::servingProblems();

        $this->line('OAuth: '.($isEnabled ? 'on' : 'off'));
        $adminSwitchState = $mcpOAuthServer->adminSwitchState();
        $this->line('Admin setting: '.$adminSwitchState);

        if ($adminSwitchState === 'unbound (off)') {
            $this->warn('Bind AdminSwitchContract to supply the product default and let administrators turn OAuth off.');
        }

        foreach (RetiredEnvironmentGuard::presentPublishedKeys($config) as $retiredKey) {
            $this->warn("Remove {$retiredKey} from the product config and rebuild the config cache before enabling OAuth.");
        }

        $this->line('Issuer: '.$mcpOAuthServer->issuer());

        if ($isEnabled && ! $hasValidIssuer) {
            $this->error('APP_URL must be an HTTPS origin. HTTP is allowed only on localhost, 127.0.0.1 or [::1].');
        }

        if (preg_match('~\A[^:/]+://[^/]*~', $mcpOAuthServer->issuer(), $origin) === 1 && strtolower($origin[0]) !== $origin[0]) {
            $this->warn('Write the scheme and host of APP_URL in lower case: clients compare the issuer as an exact string.');
        }

        if (preg_match('~\A(https://[^/]*:443|http://[^/]*:80)(/|\z)~i', $mcpOAuthServer->issuer()) === 1) {
            $this->warn('Leave the default port out of APP_URL: clients compare the issuer as an exact string.');
        }

        $this->line('Resource: '.$mcpOAuthServer->resourceIdentifier());
        $this->line('Passport keys: '.$keySource.', '.($hasUsableKeys ? 'usable' : 'missing or unusable'));
        $this->line('Foreign Passport routes: '.($foreignRouteNames === [] ? 'none' : implode(', ', $foreignRouteNames)));
        $this->line('laravel/mcp OAuth routes: '.($laravelMcpRouteNames === [] ? 'none' : implode(', ', $laravelMcpRouteNames)));
        $this->line('Package routes: '.($servingProblems === [] ? 'served at the origin' : implode('; ', $servingProblems)));
        $cimdProblems = $mcpOAuthServer->clientMetadataDocumentReadinessProblems();
        $this->line('CIMD: '.($isEnabled && $cimdProblems === [] ? 'on' : 'off'));

        foreach ($cimdProblems as $problem) {
            $this->warn($problem);
        }

        if (app()->bound(ClientMetadataDocumentFetcherContract::class)
            && ! app(ClientMetadataDocumentFetcherContract::class) instanceof OutboundClientMetadataDocumentFetcher) {
            $this->warn('ClientMetadataDocumentFetcherContract is bound to a product fetcher, not the package\'s guarded one: it must apply the qiick/laravel-outbound SSRF guard itself.');
        }

        $this->reportPassportPurgeSchedule($schedule, $mcpOAuthServer);

        if ($isEnabled && Cache::getStore() instanceof ArrayStore) {
            $this->warn('The array cache store forgets a consent request before the user can approve it, so every approval gets a 403. Use a database or Redis store.');
        }

        $hasSessionGuard = self::hasSessionGuard($config);
        // Without the product MCP flag Passport's own server runs, and rotation stays with the host.
        $hasRefreshTokenRotation = ! $mcpOAuthServer->hasProductMcpFlag() || Passport::$revokeRefreshTokenAfterUse;

        if (! $hasRefreshTokenRotation) {
            $this->error('Remove Passport::$revokeRefreshTokenAfterUse = false: MCP OAuth always rotates refresh tokens, so the setting does not apply.');
        }

        if ($isEnabled && ! $hasSessionGuard) {
            $this->error(InvalidMcpOAuthConfigException::passportGuardNotStateful()->getMessage());
        }

        $this->line('Orphaned client metadata: '.self::orphanedMetadataReport());
        $triggerStatus = self::clientOrganisationTriggerReport();
        $this->line('Client organisation trigger: '.$triggerStatus);
        $this->reportSubjectAttribution($subjectAttribution);

        $triggerProblem = $config->get('mcp-oauth.migrations.client_organisation_trigger') === true && $triggerStatus !== 'installed'
            ? "Expected client organisation trigger is {$triggerStatus}." : null;
        $schemaProblems = $schema->problems($isEnabled, $triggerProblem);

        if ($schemaProblems !== []) {
            $this->error('OAuth schema check failed. Run the package migrations and check the database privileges.');

            foreach ($schemaProblems as $problem) {
                $this->error($problem);
            }
        }

        $companionProblems = $clientMetadata->companionConfigurationProblems();

        foreach ($companionProblems as $problem) {
            $this->warn($problem);
        }

        $isHealthy = $foreignRouteNames === [] && $laravelMcpRouteNames === [] && $companionProblems === [] && $schemaProblems === [] && $hasRefreshTokenRotation
            && (! $isEnabled || ($hasUsableKeys && $hasValidIssuer && $hasSessionGuard && $servingProblems === []));

        return $isHealthy ? self::SUCCESS : self::FAILURE;
    }

    private static function hasSessionGuard(ConfigRepository $config): bool
    {
        $guardName = $config->get('passport.guard');

        try {
            return Auth::guard(is_string($guardName) ? $guardName : null) instanceof StatefulGuard;
        } catch (InvalidArgumentException) {
            // The guard, its driver or its user provider is not defined.
            return false;
        }
    }

    private function reportPassportPurgeSchedule(Schedule $schedule, McpOAuthServer $server): void
    {
        foreach ($schedule->events() as $scheduledEvent) {
            $command = $scheduledEvent->command;

            if ($command === null || preg_match('~(?:^|\s)[\x22\x27]?passport:purge[\x22\x27]?(?:\s|$)~', $command) !== 1) {
                continue;
            }

            $input = new StringInput($command);
            $minimumHours = $server->refreshTokenLifetime()->d * UnitValue::HOURS_PER_DAY;
            $hasEnoughHistory = filter_var(
                $input->getParameterOption('--hours', onlyParams: true),
                FILTER_VALIDATE_INT,
                ['options' => ['min_range' => $minimumHours]],
            ) !== false;

            if (! $input->hasParameterOption('--expired', true) || $input->hasParameterOption('--revoked', true) || ! $hasEnoughHistory) {
                $this->warn("Schedule passport:purge --expired --hours={$minimumHours} or greater to preserve refresh-token reuse detection.");

                return;
            }
        }
    }

    private static function clientOrganisationTriggerReport(): string
    {
        $metadata = new OAuthClientMetadata;

        try {
            $connection = $metadata->getConnection();
            $prefix = $connection->getTablePrefix();
            $sql = match ($connection->getDriverName()) {
                'sqlite' => "SELECT 1 FROM sqlite_schema WHERE type = 'trigger' AND tbl_name = ? AND name = ?",
                'mysql', 'mariadb' => "SELECT 1 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() AND EVENT_OBJECT_TABLE = ? AND TRIGGER_NAME = ? AND ACTION_TIMING = 'BEFORE' AND EVENT_MANIPULATION = 'UPDATE'",
                'pgsql' => "SELECT 1 FROM pg_trigger WHERE tgrelid = to_regclass(quote_ident(?)) AND tgname = ? AND NOT tgisinternal AND tgenabled IN ('O', 'A')",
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
}
