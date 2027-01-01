<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Laravel;

use Carbon\CarbonInterval;
use Closure;
use Illuminate\Auth\Events\Logout;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Routing\Events\Routing;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;
use Inertia\Inertia;
use Laravel\Passport\Bridge\AccessTokenRepository as PassportAccessTokenRepository;
use Laravel\Passport\Bridge\AuthCodeRepository as PassportAuthCodeRepository;
use Laravel\Passport\Bridge\RefreshTokenRepository as PassportRefreshTokenRepository;
use Laravel\Passport\Client;
use Laravel\Passport\Events\AccessTokenCreated;
use Laravel\Passport\Passport;
use Laravel\Passport\Scope;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use Qiick\McpOAuth\Actions\BindAccessTokenAction;
use Qiick\McpOAuth\Actions\RevokeAuthCodeTokensAction;
use Qiick\McpOAuth\Actions\RevokeGrantTokensAction;
use Qiick\McpOAuth\Actions\RevokeTokenAction;
use Qiick\McpOAuth\Bridge\FamilyRevokingRefreshTokenRepository;
use Qiick\McpOAuth\Bridge\McpAuthCodeGrant;
use Qiick\McpOAuth\Bridge\McpResourceServer;
use Qiick\McpOAuth\Bridge\OneShotAuthCodeRepository;
use Qiick\McpOAuth\Bridge\ResourceAccessTokenRepository;
use Qiick\McpOAuth\Bridge\ResourceRefreshGrant;
use Qiick\McpOAuth\Bridge\ResourceScopeRepository;
use Qiick\McpOAuth\ClientMetadataUriGuard;
use Qiick\McpOAuth\ClientThrottleKey;
use Qiick\McpOAuth\Console\Commands\CheckMcpOAuthCommand;
use Qiick\McpOAuth\Console\Commands\CompleteRevocationsCommand;
use Qiick\McpOAuth\Console\Commands\PruneAuthCodeExchangesCommand;
use Qiick\McpOAuth\Console\Commands\PruneRevokedRecordsCommand;
use Qiick\McpOAuth\Console\Commands\PruneUnusedClientsCommand;
use Qiick\McpOAuth\Console\Commands\RevokeCimdClientsCommand;
use Qiick\McpOAuth\Console\Commands\RotateSigningKeysCommand;
use Qiick\McpOAuth\Contracts\ApiKeyAuthenticatorContract;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\ClientMetadataDocumentFetcherContract;
use Qiick\McpOAuth\Contracts\ConsentProviderContract;
use Qiick\McpOAuth\Contracts\ConsentViewContract;
use Qiick\McpOAuth\Contracts\GrantAuthorizerContract;
use Qiick\McpOAuth\Contracts\GrantCeilingContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Contracts\McpCredentialBinderContract;
use Qiick\McpOAuth\Data\ConsentPageData;
use Qiick\McpOAuth\Exceptions\InvalidMcpOAuthConfigException;
use Qiick\McpOAuth\Exceptions\OAuthReportException;
use Qiick\McpOAuth\Http\Controllers\AuthorizeClientController;
use Qiick\McpOAuth\Internal\BlockedHostCatalog;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use Qiick\McpOAuth\Internal\ConsumedAuthCodeGrant;
use Qiick\McpOAuth\Internal\GrantBindingColumn;
use Qiick\McpOAuth\Internal\NullAuditLogger;
use Qiick\McpOAuth\Internal\OutboundClientMetadataDocumentFetcher;
use Qiick\McpOAuth\Internal\TokenEncryptionKeyService;
use Qiick\McpOAuth\McpBearerTokenResponse;
use Qiick\McpOAuth\McpOAuthReadiness;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\RedirectUriGuard;
use Qiick\McpOAuth\RetiredEnvironmentGuard;
use Qiick\McpOAuth\Services\ConsentPageService;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\InstallationGrantLifetimeService;
use Qiick\McpOAuth\Services\PendingAuthorizationRequestService;
use Qiick\McpOAuth\Services\ResourceIndicatorsService;
use Qiick\McpOAuth\Views\InertiaConsentView;
use ReflectionFunction;
use ReflectionProperty;
use SensitiveParameter;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\VarDumper\Cloner\AbstractCloner;
use Symfony\Component\VarDumper\VarDumper;

/**
 * Registers the package in a Laravel app. Auto-discovered through
 * `extra.laravel.providers` in composer.json.
 *
 * Always calls `Passport::ignoreRoutes()` and turns the device grant off in
 * `register()`, even with OAuth off: the package owns `/oauth/*`. Token TTLs, the wire scope
 * (`tokensCan` / `defaultScopes`), stripping ClientCredentialsGrant,
 * `McpBearerTokenResponse`, rate limiters for DCR / authorize / token /
 * revoke (per-IP via ClientThrottleKey and per-client when known; 429 with
 * Retry-After), and the family-revoking refresh-token repository binding
 * land in `register()` / `boot()`, with the AccessTokenCreated binding. Once
 * the product sets `mcp_enabled`, boot fails closed when ConsentViewContract,
 * ConsentProviderContract or GrantStoreContract is not bound; until then missing
 * product adapters are allowed so products can install before writing them.
 *
 * @api
 */
final class McpOAuthServiceProvider extends ServiceProvider
{
    /** The routes a request is matched against were checked once: they do not change after boot. */
    private bool $hasCheckedServedRoutes = false;

    public function register(): void
    {
        // Check the retired switches before using the package configuration.
        $config = $this->app->make(ConfigRepository::class);
        RetiredEnvironmentGuard::assertMayBoot($config);

        $this->mergeConfigDefaults();
        $this->forceOAuthClosedWhileRetiredEnvironmentPresent($config);

        // Always, even with OAuth off: the package owns /oauth/*, so Passport must not register its own.
        Passport::ignoreRoutes();
        Passport::$deviceCodeGrantEnabled = false;

        $this->registerDefaultBindings();
        $this->registerPassportRepositories();
        $this->registerUriGuards();
        $this->registerServer();

        // Run after Passport registers its factories, before anything resolves them in boot().
        $this->app->booting(fn () => (new PassportSigningServiceProvider($this->app))->register());
    }

    /**
     * While a retired switch is still set (maintenance / upgrade only), keep
     * the product MCP flag unset so Passport stays the host's and OAuth cannot
     * come up enabled before the operator removes the variable.
     */
    private function forceOAuthClosedWhileRetiredEnvironmentPresent(ConfigRepository $config): void
    {
        if (RetiredEnvironmentGuard::presentVariables($config) === []) {
            return;
        }

        $config->set('mcp-oauth.mcp_enabled', null);
    }

    /**
     * A published or cached config from an older release can omit nested keys;
     * the shipped defaults fill them. Existing values, including invalid ones,
     * reach validation.
     *
     * @throws InvalidMcpOAuthConfigException when the published or shipped config is not an array
     */
    private function mergeConfigDefaults(): void
    {
        $config = $this->app->make(ConfigRepository::class);
        $published = $config->get('mcp-oauth', []);
        $shipped = require __DIR__.'/../../config/mcp-oauth.php';

        if (! is_array($published) || ! is_array($shipped)) {
            throw InvalidMcpOAuthConfigException::invalidSection('mcp-oauth');
        }

        $config->set('mcp-oauth', array_replace_recursive($shipped, $published));
    }

    /**
     * The product seams with a safe default, and the session guard the authorize controller needs.
     */
    private function registerDefaultBindings(): void
    {
        // Audit is optional: the package always writes, a product binds its sink.
        $this->app->bindIf(AuditLoggerContract::class, NullAuditLogger::class);

        // The default consent page needs Inertia, which is only a suggested dependency.
        if (class_exists(Inertia::class)) {
            $this->app->bindIf(ConsentViewContract::class, InertiaConsentView::class);
        }

        // Passport gives its own AuthorizationController the session guard; the subclass needs it too.
        $this->app->when(AuthorizeClientController::class)
            ->needs(StatefulGuard::class)
            ->give(static function (Application $app): StatefulGuard {
                $guardName = $app->make(ConfigRepository::class)->get('passport.guard');
                $passportGuard = $app->make(AuthFactory::class)->guard(is_string($guardName) ? $guardName : null);

                // A token guard cannot hold the signed-in user between authorize and approve.
                if (! $passportGuard instanceof StatefulGuard) {
                    throw InvalidMcpOAuthConfigException::passportGuardNotStateful();
                }

                return $passportGuard;
            });
    }

    /**
     * Passport's repositories and the revocation actions on top of them.
     */
    private function registerPassportRepositories(): void
    {
        // Passport resolves these concretes; with OAuth on, products must bind
        // GrantStoreContract before the AuthorizationServer is first resolved.
        // Off, Passport stays the product's: its own repositories, and no GrantStoreContract needed.
        $this->app->extend(PassportAccessTokenRepository::class, function (PassportAccessTokenRepository $repository, Application $app): PassportAccessTokenRepository {
            return $this->isMcpOAuthEnabled() ? $app->make(ResourceAccessTokenRepository::class) : $repository;
        });
        $this->app->bind(PassportRefreshTokenRepository::class, function (Application $app): PassportRefreshTokenRepository {
            if (! $this->isMcpOAuthEnabled()) {
                return new PassportRefreshTokenRepository($app->make(Dispatcher::class));
            }

            return new FamilyRevokingRefreshTokenRepository(
                $app->make(Dispatcher::class),
                $app->make(GrantStoreContract::class),
                $app->make(ConfigRepository::class),
                $app->make(GrantBindingsService::class),
            );
        });

        $this->app->scoped(ConsumedAuthCodeGrant::class);

        // One-shot codes, and a code presented again revokes its tokens (RFC 9700 §4.5).
        $this->app->bind(PassportAuthCodeRepository::class, function (Application $app): PassportAuthCodeRepository {
            return $this->isMcpOAuthEnabled() ? $app->make(OneShotAuthCodeRepository::class) : new PassportAuthCodeRepository;
        });
        $this->app->bind(RevokeTokenAction::class, static function (Application $app): RevokeTokenAction {
            return new RevokeTokenAction(
                $app->make(GrantStoreContract::class),
                $app->make(FamilyRevokingRefreshTokenRepository::class),
                $app->make(McpResourceServer::class),
                $app->make(ConfigRepository::class),
                $app->make(Dispatcher::class),
                $app->make(AuditLoggerContract::class),
                TokenEncryptionKeyService::resolve($app->make(Encrypter::class)),
            );
        });
        $this->app->bind(RevokeAuthCodeTokensAction::class, static function (Application $app): RevokeAuthCodeTokensAction {
            return new RevokeAuthCodeTokensAction(
                $app->make(GrantStoreContract::class),
                $app->make(RevokeGrantTokensAction::class),
                TokenEncryptionKeyService::resolve($app->make(Encrypter::class)),
            );
        });
    }

    /**
     * Redirect and client-metadata URI checks, sharing one blocked-host catalogue.
     */
    private function registerUriGuards(): void
    {
        $this->app->singleton(BlockedHostCatalog::class, static fn (): BlockedHostCatalog => new BlockedHostCatalog);

        $this->app->singleton(RedirectUriGuard::class, function (Application $app): RedirectUriGuard {
            return new RedirectUriGuard($app->make(BlockedHostCatalog::class));
        });

        $this->app->singleton(ClientMetadataUriGuard::class, function (Application $app): ClientMetadataUriGuard {
            return new ClientMetadataUriGuard($app->make(RedirectUriGuard::class));
        });
    }

    /**
     * The server facade and its readiness check.
     */
    private function registerServer(): void
    {
        $this->app->singleton(McpOAuthServer::class, function (Application $app): McpOAuthServer {
            return new McpOAuthServer(
                $app->make(ConfigRepository::class),
                container: $app,
            );
        });

        $this->app->singleton(McpOAuthReadiness::class, function (Application $app): McpOAuthReadiness {
            return new McpOAuthReadiness($app->make(McpOAuthServer::class));
        });
    }

    /**
     * The retention commands on the product's scheduler (fleet convention
     * F9): on one server and never overlapping, so a fleet of workers runs
     * each once (with a cache store every server shares). Only while
     * `mcp_enabled` is set and `mcp-oauth.retention.schedule` is on:
     * otherwise it schedules nothing (F3).
     *
     * @throws InvalidMcpOAuthConfigException at boot when the switch is not a boolean (F1)
     */
    private function scheduleRetentionCommands(): void
    {
        // Validated at boot; read again when the scheduler is resolved, from the final config.
        $this->shouldScheduleRetention();

        $this->callAfterResolving(Schedule::class, function (Schedule $schedule): void {
            if (! $this->isMcpOAuthEnabled() || ! $this->shouldScheduleRetention()) {
                return;
            }

            $schedule->command(PruneUnusedClientsCommand::class)->hourly()->onOneServer()->withoutOverlapping();
            $schedule->command(PruneRevokedRecordsCommand::class)->daily()->onOneServer()->withoutOverlapping();
            $schedule->command(PruneAuthCodeExchangesCommand::class)->daily()->onOneServer()->withoutOverlapping();
            $schedule->command(CompleteRevocationsCommand::class)->everyFiveMinutes()->onOneServer()->withoutOverlapping();
        });
    }

    /**
     * `mcp-oauth.retention.schedule`, on when a config published before the
     * key existed lacks it (F1).
     *
     * @throws InvalidMcpOAuthConfigException
     */
    private function shouldScheduleRetention(): bool
    {
        return self::booleanConfig($this->app->make('config')->get('mcp-oauth.retention.schedule', true), 'retention.schedule');
    }

    /**
     * A boolean config value as Laravel reads one from the environment (true,
     * false, "on", "off", "1", "0", "yes", "no"), or a boot error naming the
     * key: never a cast that turns a typo into true.
     *
     * @throws InvalidMcpOAuthConfigException
     */
    private static function booleanConfig(mixed $configuredValue, string $configKey): bool
    {
        $booleanValue = is_bool($configuredValue) || is_int($configuredValue) || (is_string($configuredValue) && trim($configuredValue) !== '')
            ? filter_var($configuredValue, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE)
            : null;

        if ($booleanValue === null) {
            throw InvalidMcpOAuthConfigException::invalidBoolean($configKey);
        }

        return $booleanValue;
    }

    public function boot(): void
    {
        $this->validateConfigSwitches();
        $this->validateProductConfig();

        // Core side tables load with the package (same pattern as laravel-oidc).
        // Opt out via mcp-oauth.migrations.load when the app owns the files.
        if ($this->app->make('config')->get('mcp-oauth.migrations.load', true)) {
            $this->loadMigrationsFrom(__DIR__.'/../../database/migrations');
        }

        $this->configurePassportTokenLifetimes();
        $this->configurePassportScopes();
        $this->pinAuthorizationServer();
        Passport::useAuthorizationServerResponseType(new McpBearerTokenResponse);
        $this->renderConsentWithThePackage();
        $this->registerDumpCasters();
        $this->configureRateLimiters();
        $this->validateRemainingIntegerConfig();
        InstallationGrantLifetimeService::maximumAgeDays($this->app->make(ConfigRepository::class));

        $this->app->bindIf(ClientMetadataDocumentFetcherContract::class, OutboundClientMetadataDocumentFetcher::class);

        $this->bindAccessTokensOnCreation();
        $this->forgetPendingAuthorizationOnLogout();
        $this->assertAdaptersBoundWhileEnabled();
        $this->checkServedRoutesOnce();
        $this->scheduleRetentionCommands();

        if ($this->app->runningInConsole()) {
            $this->registerConsole();
        }
    }

    /**
     * Symfony inspects raw properties and Laravel may already have registered its cloner.
     */
    private function registerDumpCasters(): void
    {
        if (! class_exists(AbstractCloner::class)) {
            return;
        }

        $casters = array_fill_keys(
            [ConsentPageData::class, OAuthReportException::class],
            static fn (#[SensitiveParameter] ConsentPageData|OAuthReportException $holder): array => $holder->__debugInfo(),
        );
        AbstractCloner::$defaultCasters = array_replace(AbstractCloner::$defaultCasters, $casters);

        $handler = VarDumper::setHandler(null);
        VarDumper::setHandler($handler);

        if ($handler instanceof Closure) {
            foreach ((new ReflectionFunction($handler))->getClosureUsedVariables() as $capturedValue) {
                if ($capturedValue instanceof AbstractCloner) {
                    $capturedValue->addCasters($casters);
                }
            }
        }
    }

    /**
     * Passport's authorize controller renders the package's consent page.
     */
    private function renderConsentWithThePackage(): void
    {
        Passport::authorizationView(function (#[SensitiveParameter] array $parameters): Response {
            // The shape AuthorizationController passes to withParameters().
            /** @var array{request: Request, user: Authenticatable, client: Client, scopes: list<Scope>, authToken: string} $parameters */
            return app(ConsentPageService::class)->render($parameters);
        });
    }

    /**
     * Refuses laravel/mcp's own OAuth routes while the package serves OAuth:
     * after every provider booted, when uncached routes are loaded, and again
     * on the first routed request, because cached routes are restored later
     * still (route:cache).
     */
    private function checkServedRoutesOnce(): void
    {
        $this->app->booted(fn () => $this->assertNoLaravelMcpOAuthRoutesWhileEnabled());
        $this->app->make(Dispatcher::class)->listen(Routing::class, function (): void {
            if (! $this->hasCheckedServedRoutes) {
                $this->assertNoLaravelMcpOAuthRoutesWhileEnabled();
                $this->hasCheckedServedRoutes = true;
            }
        });
    }

    private function registerConsole(): void
    {
        $this->commands([
            PruneAuthCodeExchangesCommand::class,
            PruneRevokedRecordsCommand::class,
            PruneUnusedClientsCommand::class,
            CheckMcpOAuthCommand::class,
            RotateSigningKeysCommand::class,
            RevokeCimdClientsCommand::class,
            CompleteRevocationsCommand::class,
        ]);

        $this->publishes([
            __DIR__.'/../../config/mcp-oauth.php' => config_path('mcp-oauth.php'),
        ], 'mcp-oauth-config');

        $this->publishesMigrations([
            __DIR__.'/../../database/migrations' => database_path('migrations'),
        ], 'mcp-oauth-migrations');

        $this->publishes([
            __DIR__.'/../../resources/stubs/passport-token-binding-bigint.php.stub' => database_path('stubs/mcp-oauth/passport-token-binding-bigint.php.stub'),
            __DIR__.'/../../resources/stubs/passport-token-binding-uuid.php.stub' => database_path('stubs/mcp-oauth/passport-token-binding-uuid.php.stub'),
        ], 'mcp-oauth-binding-stub');
    }

    private function validateConfigSwitches(): void
    {
        $config = $this->app->make(ConfigRepository::class);

        foreach (['companion', 'cimd', 'retention', 'migrations'] as $section) {
            if (! is_array($config->get('mcp-oauth.'.$section))) {
                throw InvalidMcpOAuthConfigException::invalidSection('mcp-oauth.'.$section);
            }
        }

        foreach (['companion.enabled', 'cimd.consent_displays_metadata_document_host', 'revocation_enabled', 'bind_consent_to_browser', 'retention.schedule', 'migrations.load', 'migrations.client_organisation_trigger'] as $key) {
            $config->set('mcp-oauth.'.$key, self::booleanConfig($config->get('mcp-oauth.'.$key), $key));
        }
    }

    /** Ensures the resource and adapters can read a published config safely. */
    private function validateProductConfig(): void
    {
        $config = $this->app->make(ConfigRepository::class);
        $resourcePath = $config->get('mcp-oauth.mcp_path');

        if (! is_string($resourcePath) || preg_match('/[[:space:]?#]/', $resourcePath) !== 0 || str_contains($resourcePath, '\\')) {
            throw new InvalidMcpOAuthConfigException('mcp-oauth config [mcp_path] must be a URL path with no query or fragment.');
        }

        // Clients resolve dot segments, so the resource would name another path.
        if (array_intersect(explode('/', rawurldecode($resourcePath)), ['.', '..']) !== []) {
            throw new InvalidMcpOAuthConfigException('mcp-oauth config [mcp_path] must not contain dot segments.');
        }

        $mcpEnabled = $config->get('mcp-oauth.mcp_enabled');

        if ($mcpEnabled !== null && ! is_bool($mcpEnabled)
            && ! ($mcpEnabled instanceof Closure) && (! is_string($mcpEnabled) || trim($mcpEnabled) === '')) {
            throw new InvalidMcpOAuthConfigException('mcp-oauth config [mcp_enabled] must be a boolean, config key, closure or null.');
        }

        $userModel = $config->get('mcp-oauth.user_model');

        if ($userModel !== null && (! is_string($userModel) || ! is_a($userModel, Model::class, true))) {
            throw new InvalidMcpOAuthConfigException('mcp-oauth config [user_model] must be an Eloquent model class or null.');
        }

        $subjectProvider = $config->get('mcp-oauth.subject_provider');

        if ($subjectProvider !== null && (! is_string($subjectProvider) || trim($subjectProvider) === '')) {
            throw new InvalidMcpOAuthConfigException('mcp-oauth config [subject_provider] must be a user provider name or null.');
        }

        GrantBindingColumn::from($config);
        $this->app->make(McpOAuthServer::class)->specRevision();
    }

    /**
     * Every token Passport mints is bound to its grant before the response
     * leaves. Synchronous on purpose; never queue this listener.
     */
    private function bindAccessTokensOnCreation(): void
    {
        $this->app->make(Dispatcher::class)->listen(AccessTokenCreated::class, function (AccessTokenCreated $event): void {
            // Off, no MCP token is minted and the adapters may not be bound yet.
            if (! $this->isMcpOAuthEnabled()) {
                return;
            }

            app(BindAccessTokenAction::class)->execute($event->tokenId, $event->userId, $event->clientId);
        });
    }

    /** A pending consent outlives no sign-in: the cache keeps it beyond the session the logout ends. */
    private function forgetPendingAuthorizationOnLogout(): void
    {
        $this->app->make(Dispatcher::class)->listen(Logout::class, function (Logout $event): void {
            $request = request();
            $authToken = $request instanceof Request && $request->hasSession() ? $request->session()->get('authToken') : null;

            if ($event->user !== null && is_string($authToken)) {
                app(PendingAuthorizationRequestService::class)->forgetPage($event->user, $authToken);
            }
        });
    }

    /**
     * Once the product sets `mcp_enabled`, the OAuth endpoints
     * cannot work without these adapters, so boot fails with a clear message
     * instead of a 500 on the first request. Until then, a product may install the
     * package before writing its adapters.
     *
     * @throws InvalidMcpOAuthConfigException
     */
    private function assertAdaptersBoundWhileEnabled(): void
    {
        if (! $this->isMcpOAuthEnabled()) {
            return;
        }

        $remediesByContract = [
            ConsentViewContract::class => 'Install inertiajs/inertia-laravel for the default consent page, or bind your own ConsentViewContract.',
            ConsentProviderContract::class => 'Bind the product ConsentProviderContract that says what a user may grant.',
            GrantStoreContract::class => 'Bind the product GrantStoreContract that stores consented grants.',
            GrantCeilingContract::class => 'Bind the product GrantCeilingContract that issues Access ceilings for approvals.',
            GrantAuthorizerContract::class => 'Bind the product GrantAuthorizerContract that decides what an OAuth grant may do at /mcp.',
            ApiKeyAuthenticatorContract::class => 'Bind the product ApiKeyAuthenticatorContract that authenticates its API keys at /mcp.',
            McpCredentialBinderContract::class => 'Bind the product McpCredentialBinderContract that puts the credential on the /mcp request.',
        ];

        foreach ($remediesByContract as $contract => $remedy) {
            if (! $this->app->bound($contract)) {
                throw InvalidMcpOAuthConfigException::missingAdapter($contract, $remedy);
            }
        }
    }

    /**
     * Passport stays with the host until the product wires the package and
     * clears the retired switches. The admin setting is read per request.
     */
    private function isMcpOAuthEnabled(): bool
    {
        return app(McpOAuthServer::class)->hasProductMcpFlag();
    }

    /**
     * Applies access, refresh and auth-code TTLs from mcp-oauth config onto
     * Passport (global per app; products that already own Passport as an IdP
     * are out of scope for 1.x). Invalid values
     * fail closed at boot; they are never floored or replaced.
     */
    private function configurePassportTokenLifetimes(): void
    {
        /** @var ConfigRepository $config */
        $config = $this->app->make(ConfigRepository::class);

        $accessTokenTtlMinutes = BoundedPositiveInt::require(
            $config->get('mcp-oauth.access_token_ttl_minutes'),
            'access_token_ttl_minutes',
            BoundedPositiveInt::ACCESS_TOKEN_TTL_MINUTES_MAX,
        );
        $refreshTokenTtlDays = BoundedPositiveInt::require(
            $config->get('mcp-oauth.refresh_token_ttl_days'),
            'refresh_token_ttl_days',
            BoundedPositiveInt::REFRESH_TOKEN_TTL_DAYS_MAX,
        );
        $authCodeTtlMinutes = BoundedPositiveInt::require(
            $config->get('mcp-oauth.auth_code_ttl_minutes'),
            'auth_code_ttl_minutes',
            BoundedPositiveInt::AUTH_CODE_TTL_MINUTES_MAX,
        );

        Passport::tokensExpireIn(CarbonInterval::minutes($accessTokenTtlMinutes));
        Passport::refreshTokensExpireIn(CarbonInterval::days($refreshTokenTtlDays));
        $this->hardenAuthorizationServer($authCodeTtlMinutes);
    }

    /**
     * Passport hardcodes AuthCodeGrant at PT10M and always enables
     * ClientCredentialsGrant. Patch the live AuthorizationServer: set the
     * validated auth-code TTL, and, once the product sets `mcp_enabled`, drop
     * every grant outside the server's own (client_credentials, whose
     * hard-coded `*` scope must never be issued for MCP, and password or
     * implicit if a product enables them), so the token endpoint's own check
     * is not the only guard. Off, the product's Passport grants stay. Retrofits an already-resolved singleton.
     */
    private function hardenAuthorizationServer(int $authCodeTtlMinutes): void
    {
        $authCodeInterval = CarbonInterval::minutes($authCodeTtlMinutes);

        $harden = fn (AuthorizationServer $authorizationServer) => $this->hardenServer($authorizationServer, $authCodeInterval);

        $this->app->afterResolving(AuthorizationServer::class, $harden);

        if ($this->app->resolved(AuthorizationServer::class)) {
            $harden($this->app->make(AuthorizationServer::class));
        }
    }

    /**
     * With OAuth on, only the MCP grants stay enabled; the auth code grant gets
     * the package TTL, and with several resources the resource-aware scope and
     * refresh handling.
     */
    private function hardenServer(AuthorizationServer $authorizationServer, CarbonInterval $authCodeInterval): void
    {
        $enabledGrantTypesProperty = new ReflectionProperty($authorizationServer, 'enabledGrantTypes');
        /** @var array<string, object> $enabledGrantTypes */
        $enabledGrantTypes = $enabledGrantTypesProperty->getValue($authorizationServer);
        // Off, Passport stays the product's: its own grants are left as they are.
        $isMcpOAuthEnabled = $this->isMcpOAuthEnabled();
        // The MCP grants, and `personal_access`: this hook also runs on the
        // separate server Passport gives PersonalAccessTokenFactory, so the
        // product's own createToken() keeps working. A local list, not a
        // class constant: pcov never covers a constant.
        $serverGrantTypes = [...McpOAuthServer::supportedGrantTypes(), 'personal_access'];
        $hasAdditionalResources = $isMcpOAuthEnabled && app(McpOAuthServer::class)->registeredResources() !== [];

        foreach ($enabledGrantTypes as $grantIdentifier => $grant) {
            // Password, implicit, client credentials, device: whatever Passport enables.
            if ($isMcpOAuthEnabled && ! in_array($grantIdentifier, $serverGrantTypes, true)) {
                unset($enabledGrantTypes[$grantIdentifier]);

                continue;
            }

            if (! $grant instanceof AuthCodeGrant) {
                continue;
            }

            if ($isMcpOAuthEnabled) {
                $grant = new McpAuthCodeGrant(
                    app(PassportAuthCodeRepository::class),
                    app(PassportRefreshTokenRepository::class),
                    $authCodeInterval,
                    app(RedirectUriGuard::class),
                );
                $grant->setRefreshTokenTTL(Passport::refreshTokensExpireIn());
                $authorizationServer->enableGrantType($grant, Passport::tokensExpireIn());
                $enabledGrantTypes[$grantIdentifier] = $grant;
            } else {
                $authCodeTtlProperty = new ReflectionProperty(AuthCodeGrant::class, 'authCodeTTL');
                $authCodeTtlProperty->setValue($grant, $authCodeInterval);
            }

            if ($hasAdditionalResources) {
                $grant->setScopeRepository(app(ResourceScopeRepository::class));
            }
        }

        $enabledGrantTypesProperty->setValue($authorizationServer, $enabledGrantTypes);

        if ($isMcpOAuthEnabled && isset($enabledGrantTypes['refresh_token'])) {
            $this->enableResourceRefreshGrant($authorizationServer, $hasAdditionalResources);
        }
    }

    /**
     * Replaces Passport's refresh grant with one that keeps each token's resource.
     */
    private function enableResourceRefreshGrant(AuthorizationServer $authorizationServer, bool $hasAdditionalResources): void
    {
        $refreshGrant = new ResourceRefreshGrant(
            app(FamilyRevokingRefreshTokenRepository::class),
            app(ConfigRepository::class),
            app(ResourceIndicatorsService::class),
        );
        $refreshGrant->setRefreshTokenTTL(Passport::refreshTokensExpireIn());
        $authorizationServer->enableGrantType($refreshGrant, Passport::tokensExpireIn());

        if ($hasAdditionalResources) {
            $refreshGrant->setScopeRepository(app(ResourceScopeRepository::class));
            $refreshGrant->setAccessTokenRepository(app(ResourceAccessTokenRepository::class));
        }
    }

    /**
     * Fails closed, like a missing adapter, while OAuth is on and laravel/mcp's
     * own OAuth routes are mounted: they would serve Host-derived documents
     * beside the package's.
     *
     * @throws InvalidMcpOAuthConfigException
     */
    private function assertNoLaravelMcpOAuthRoutesWhileEnabled(): void
    {
        $laravelMcpRouteNames = McpOAuthRoutes::laravelMcpOAuthRouteNames();

        if ($this->isMcpOAuthEnabled() && $laravelMcpRouteNames !== []) {
            throw InvalidMcpOAuthConfigException::laravelMcpOAuthRoutesMounted($laravelMcpRouteNames);
        }
    }

    /**
     * laravel/mcp builds its own discovery documents (`Mcp::oauthRoutes()`)
     * from `mcp.authorization_server`, else from url('/'), the request Host.
     * The package never mounts them, but a product that also calls it gets
     * the issuer (APP_URL), never a Host-derived one. A
     * value the product set is kept.
     */
    private function pinAuthorizationServer(): void
    {
        $config = $this->app->make(ConfigRepository::class);

        if ($config->get('mcp.authorization_server') === null) {
            $config->set('mcp.authorization_server', $this->app->make(McpOAuthServer::class)->issuer());
        }
    }

    /**
     * Registers the wire scope descriptions and default scope.
     */
    private function configurePassportScopes(): void
    {
        /** @var McpOAuthServer $server */
        $server = $this->app->make(McpOAuthServer::class);

        Passport::tokensCan($server->scopeDescriptions());
        Passport::defaultScopes([McpOAuthServer::WIRE_SCOPE]);
    }

    /**
     * Named limiters for DCR, authorize, token and revoke.
     * Routes attach `throttle:mcp-oauth-*` when those endpoints land.
     * Per-IP keys use ClientThrottleKey; per-client keys use
     * `client_id` or HTTP Basic username when present. Exceeded limits
     * answer 429 with Retry-After.
     */
    private function configureRateLimiters(): void
    {
        /** @var ConfigRepository $config */
        $config = $this->app->make(ConfigRepository::class);

        $registrationsPerMinute = $this->rateLimitPerMinute($config, 'registrations_per_minute');
        $registrationsPerDay = BoundedPositiveInt::require(
            $config->get('mcp-oauth.registrations_per_day'),
            'registrations_per_day',
            BoundedPositiveInt::REGISTRATIONS_PER_DAY_MAX,
        );
        $authorizePerMinute = $this->rateLimitPerMinute($config, 'authorize_requests_per_minute');
        $authorizePerClient = $this->rateLimitPerMinute($config, 'authorize_requests_per_client_per_minute');
        $tokenPerMinute = $this->rateLimitPerMinute($config, 'token_requests_per_minute');
        $tokenPerClient = $this->rateLimitPerMinute($config, 'token_requests_per_client_per_minute');
        $revokePerMinute = $this->rateLimitPerMinute($config, 'revoke_requests_per_minute');
        $revokePerClient = $this->rateLimitPerMinute($config, 'revoke_requests_per_client_per_minute');

        RateLimiter::for('mcp-oauth-register', function (Request $request) use ($registrationsPerMinute, $registrationsPerDay): array {
            return $this->rateLimitsFor($request, 'register', $registrationsPerMinute, null, $registrationsPerDay);
        });

        RateLimiter::for('mcp-oauth-authorize', function (Request $request) use ($authorizePerMinute, $authorizePerClient): array {
            return $this->rateLimitsFor($request, 'authorize', $authorizePerMinute, $authorizePerClient);
        });

        RateLimiter::for('mcp-oauth-consent-preview', function (Request $request) use ($authorizePerMinute): array {
            return $this->rateLimitsFor($request, 'consent-preview', $authorizePerMinute, null);
        });

        RateLimiter::for('mcp-oauth-token', function (Request $request) use ($tokenPerMinute, $tokenPerClient): array {
            return $this->rateLimitsFor($request, 'token', $tokenPerMinute, $tokenPerClient);
        });

        RateLimiter::for('mcp-oauth-revoke', function (Request $request) use ($revokePerMinute, $revokePerClient): array {
            return $this->rateLimitsFor($request, 'revoke', $revokePerMinute, $revokePerClient);
        });
    }

    private function rateLimitPerMinute(ConfigRepository $config, string $configKey): int
    {
        return BoundedPositiveInt::require(
            $config->get('mcp-oauth.'.$configKey),
            $configKey,
            BoundedPositiveInt::RATE_LIMIT_PER_MINUTE_MAX,
        );
    }

    /**
     * Fail-closed check of the integer keys read later than boot (the
     * /mcp auth-failure limiter, the DCR cap, retention and CIMD). Their
     * features land or run on request or schedule; validating here keeps a
     * hostile or mistyped env from shipping until the first request finds it.
     */
    private function validateRemainingIntegerConfig(): void
    {
        /** @var ConfigRepository $config */
        $config = $this->app->make(ConfigRepository::class);

        $maximumsByConfigKey = [
            'mcp_auth_failures_per_minute' => BoundedPositiveInt::RATE_LIMIT_PER_MINUTE_MAX,
            'registrations_global_cap' => BoundedPositiveInt::REGISTRATIONS_GLOBAL_CAP_MAX,
            'unused_client_retention_hours' => BoundedPositiveInt::UNUSED_CLIENT_RETENTION_HOURS_MAX,
            'revoked_retention_days' => BoundedPositiveInt::REVOKED_RETENTION_DAYS_MAX,
            'host_block_chunk_size' => BoundedPositiveInt::HOST_BLOCK_CHUNK_SIZE_MAX,
            'cimd.max_document_bytes' => BoundedPositiveInt::CIMD_MAX_DOCUMENT_BYTES_MAX,
            'cimd.timeout_seconds' => BoundedPositiveInt::CIMD_TIMEOUT_SECONDS_MAX,
            'cimd.cache_min_seconds' => BoundedPositiveInt::CIMD_CACHE_SECONDS_MAX,
            'cimd.cache_max_seconds' => BoundedPositiveInt::CIMD_CACHE_SECONDS_MAX,
        ];

        $validatedValuesByConfigKey = [];

        foreach ($maximumsByConfigKey as $configKey => $maximum) {
            $validatedValuesByConfigKey[$configKey] = BoundedPositiveInt::require($config->get('mcp-oauth.'.$configKey), $configKey, $maximum);
        }

        $cacheMinSeconds = $validatedValuesByConfigKey['cimd.cache_min_seconds'];
        $cacheMaxSeconds = $validatedValuesByConfigKey['cimd.cache_max_seconds'];

        if ($cacheMinSeconds > $cacheMaxSeconds) {
            throw InvalidMcpOAuthConfigException::cimdCacheBoundsReversed($cacheMinSeconds, $cacheMaxSeconds);
        }
    }

    /**
     * @return list<Limit>
     */
    private function rateLimitsFor(Request $request, string $bucket, int $perIp, ?int $perClient, ?int $perDay = null): array
    {
        $tooManyRequests = static function (Request $rateLimitedRequest, array $headers) {
            return response()->json([
                'error' => 'temporarily_unavailable',
                'error_description' => 'Too many requests. Try again later.',
            ], 429, $headers);
        };

        $addressKey = ClientThrottleKey::fromRequest($request);
        $limits = [
            Limit::perMinute($perIp)
                ->by($bucket.':ip:'.$addressKey)
                ->response($tooManyRequests),
        ];

        if ($perDay !== null) {
            $limits[] = Limit::perDay($perDay)
                ->by($bucket.':day:'.$addressKey)
                ->response($tooManyRequests);
        }

        if ($perClient === null) {
            return $limits;
        }

        $clientId = self::oauthClientIdFromRequest($request);

        if ($clientId === null) {
            return $limits;
        }

        $limits[] = Limit::perMinute($perClient)
            ->by($bucket.':client:'.$addressKey.':'.$clientId)
            ->response($tooManyRequests);

        return $limits;
    }

    /**
     * Client id where league reads it: the query of `GET oauth/authorize`,
     * otherwise the body, else the HTTP Basic username. Never the query of a
     * POST, which a client could vary to change bucket, and lower-cased so
     * case variants of one UUID share a bucket. A repeated id keys nothing.
     */
    private static function oauthClientIdFromRequest(Request $request): ?string
    {
        $parameters = $request->isMethod('GET') ? $request->query->all() : $request->request->all();
        $clientId = $parameters['client_id'] ?? $request->getUser();

        return is_string($clientId) && $clientId !== '' ? strtolower($clientId) : null;
    }
}
