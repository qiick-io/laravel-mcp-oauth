<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Tests\Http\Server;

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Laravel\Mcp\Facades\Mcp;
use Laravel\Mcp\Server\Middleware\AddWwwAuthenticateHeader;
use Laravel\Passport\Passport;
use League\OAuth2\Server\Exception\OAuthServerException;
use Qiick\McpOAuth\AccessTokenAuthenticator;
use Qiick\McpOAuth\Contracts\AdminSwitchContract;
use Qiick\McpOAuth\Contracts\ApiKeyAuthenticatorContract;
use Qiick\McpOAuth\Contracts\ClientMetadataDocumentFetcherContract;
use Qiick\McpOAuth\Contracts\ClientMetadataDocumentSwitchContract;
use Qiick\McpOAuth\Contracts\ConsentProviderContract;
use Qiick\McpOAuth\Contracts\ConsentViewContract;
use Qiick\McpOAuth\Contracts\GrantAuthorizerContract;
use Qiick\McpOAuth\Contracts\GrantCeilingContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Contracts\McpCredentialBinderContract;
use Qiick\McpOAuth\Data\AuthorizationDecisionData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Data\ProtectedResourceDefinitionData;
use Qiick\McpOAuth\Events\McpConsentApprovedEvent;
use Qiick\McpOAuth\Http\Middleware\McpBearerAuthenticationMiddleware;
use Qiick\McpOAuth\Http\Middleware\McpChallengeMiddleware;
use Qiick\McpOAuth\Internal\OutboundClientMetadataDocumentFetcher;
use Qiick\McpOAuth\McpOAuthRoutes;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Testing\FakeAdminSwitch;
use Qiick\McpOAuth\Testing\FakeApiKeyAuthenticator;
use Qiick\McpOAuth\Testing\FakeClientMetadataDocumentSwitch;
use Qiick\McpOAuth\Testing\FakeConsentProvider;
use Qiick\McpOAuth\Testing\FakeGrantAuthorizer;
use Qiick\McpOAuth\Testing\FakeMcpCredentialBinder;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;
use Qiick\McpOAuth\Tests\Support\TestDatabaseConnection;
use Qiick\McpOAuth\Tests\Support\TestGrantCeiling;
use Qiick\McpOAuth\Tests\Support\TestUser;
use Qiick\Outbound\Http\OutboundHttpStackData;
use Qiick\Outbound\Testing\FakeHostResolver;
use Qiick\Outbound\Testing\FakeOutboundHttpFactory;
use RuntimeException;

/**
 * The product side of the `http` group: what an adopting app wires (design
 * §5), with state every `php -S` worker shares. Configured from the process
 * environment the test passes:
 *
 * - `MCP_HTTP_APP_URL`: the server's own origin, so issuer and resource match
 *   the address the client calls;
 * - `MCP_HTTP_STORAGE`: a directory for the Passport keys, the cache files
 *   and, on SQLite, the database file.
 *
 * Each request reads the flag files in that directory. Tests use them to
 * disable OAuth or simulate missing signing keys and remove them afterwards.
 */
final class HttpFlowServiceProvider extends ServiceProvider
{
    /** The product's admin switch is off. */
    public const string ADMIN_SWITCH_OFF_FLAG = 'admin-switch-off';

    /** Passport finds no key files. */
    public const string KEYS_MISSING_FLAG = 'keys-missing';

    /** The fixture uses shared database-backed keys. */
    public const string MANAGED_KEYS_FLAG = 'managed-keys';

    public const string CIMD_ENABLED_FLAG = 'cimd-enabled';

    public const string CIMD_CLIENT_IDENTIFIER = 'https://client.example/oauth-client.json';

    public const string COMPANION_ENABLED_FLAG = 'companion-enabled';

    public const string GRANT_DENIED_FLAG = 'grant-denied';

    public const string REFRESH_RACE_FLAG = 'refresh-race';

    public const string CONSENT_RACE_FLAG = 'consent-race';

    public const string AUTH_CODE_FAILURE_FLAG = 'auth-code-failure';

    public const string CONSENT_DOUBLE_SUBMIT_FLAG = 'consent-double-submit';

    public function register(): void
    {
        $storagePath = (string) getenv('MCP_HTTP_STORAGE');
        $config = $this->app['config'];

        // Fixed, not random: every worker must read the others' cookies.
        $config->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
        $config->set('app.url', (string) getenv('MCP_HTTP_APP_URL'));
        $timeZone = getenv('MCP_OAUTH_TEST_TIMEZONE') ?: 'UTC';
        $config->set('app.timezone', $timeZone);
        date_default_timezone_set($timeZone);
        TestDatabaseConnection::configure($config, $storagePath.'/database.sqlite');
        // Errors reach the test through the server's stderr.
        $config->set('logging.default', 'stderr');
        $config->set('session.driver', 'cookie');
        $config->set('cache.default', 'file');
        $config->set('cache.stores.file', ['driver' => 'file', 'path' => $storagePath.'/cache', 'lock_path' => $storagePath.'/cache']);
        $config->set('auth.providers.users.model', TestUser::class);
        $config->set('passport.guard', 'web');
        $config->set('mcp.redirect_domains', ['*']);
        $config->set('mcp-oauth.mcp_enabled', true);
        // The servers speak plain HTTP on loopback, where the HTTP client drops the Secure consent cookie.
        $config->set('mcp-oauth.bind_consent_to_browser', false);
        // All browser scenarios share loopback and this cache until the group ends.
        $config->set('mcp-oauth.registrations_per_minute', 60);
        $config->set('mcp-oauth.authorize_requests_per_minute', 120);

        if (is_file($storagePath.'/'.self::CIMD_ENABLED_FLAG)) {
            $factory = FakeOutboundHttpFactory::fake([
                self::CIMD_CLIENT_IDENTIFIER => Factory::response([
                    'client_id' => self::CIMD_CLIENT_IDENTIFIER,
                    'client_name' => 'CIMD HTTP client',
                    'redirect_uris' => ['http://127.0.0.1:9/callback'],
                    'grant_types' => ['authorization_code', 'refresh_token'],
                ]),
            ]);
            $factory->preventStrayRequests();
            $resolver = (new FakeHostResolver)->with('client.example', ['8.8.8.8']);
            $this->app->instance(ClientMetadataDocumentFetcherContract::class, new OutboundClientMetadataDocumentFetcher(
                $config,
                OutboundHttpStackData::make($resolver, httpFactory: $factory),
            ));
        }

        $this->app->instance(AdminSwitchContract::class, new FakeAdminSwitch(isEnabled: ! is_file($storagePath.'/'.self::ADMIN_SWITCH_OFF_FLAG)));
        $this->app->instance(ClientMetadataDocumentSwitchContract::class, new FakeClientMetadataDocumentSwitch(
            isEnabled: is_file($storagePath.'/'.self::CIMD_ENABLED_FLAG),
        ));
        $this->app->instance(ConsentProviderContract::class, new FakeConsentProvider(AuthorizeFlowTestCase::defaultConsentOptions()));
        $this->app->bind(ConsentViewContract::class, HtmlConsentView::class);
        $this->app->bind(GrantStoreContract::class, DatabaseGrantStore::class);
        $this->app->bind(GrantCeilingContract::class, TestGrantCeiling::class);
        $denial = is_file($storagePath.'/'.self::GRANT_DENIED_FLAG)
            ? AuthorizationDecisionData::insufficientScope('mcp:read', 'The product no longer permits this grant.')
            : null;
        $this->app->instance(GrantAuthorizerContract::class, new FakeGrantAuthorizer($denial));
        $this->app->instance(ApiKeyAuthenticatorContract::class, new FakeApiKeyAuthenticator(['ak_valid']));
        $this->app->instance(McpCredentialBinderContract::class, new FakeMcpCredentialBinder);

        if (is_file($storagePath.'/'.self::MANAGED_KEYS_FLAG)) {
            Passport::$keyPath = null;
        } else {
            // A directory without keys stands for configured keys lost from their mount.
            Passport::loadKeysFrom(is_file($storagePath.'/'.self::KEYS_MISSING_FLAG) ? $storagePath.'/cache' : $storagePath);
        }
    }

    public function boot(): void
    {
        $storagePath = (string) getenv('MCP_HTTP_STORAGE');
        $this->app['config']->set('mcp-oauth.cimd.consent_displays_metadata_document_host', true);

        if (is_file($storagePath.'/'.self::COMPANION_ENABLED_FLAG)) {
            $server = $this->app->make(McpOAuthServer::class);
            $resource = $server->issuer().'/companion';
            $server->registerResource(new ProtectedResourceDefinitionData($resource, 'companion:device', ['companion']));

            Route::get('/companion', static function (Request $request, AccessTokenAuthenticator $authenticator) use ($resource) {
                $outcome = $authenticator->authenticate($request, $resource, operation: 'companion.read');

                return $outcome instanceof GrantRecordData ? response()->json(['grant_id' => $outcome->id])
                    : response()->json(['error' => $outcome->error], $outcome->error === 'insufficient_scope' ? 403 : 401);
            });
        }

        if (is_file($storagePath.'/'.self::REFRESH_RACE_FLAG)) {
            $this->synchroniseRefreshValidation($storagePath);
        }

        if (is_file($storagePath.'/'.self::CONSENT_RACE_FLAG)) {
            $this->synchroniseConsentValidation($storagePath);
        }

        if (is_file($storagePath.'/'.self::CONSENT_DOUBLE_SUBMIT_FLAG)) {
            $this->synchroniseConsentValidation($storagePath, isHeldUntilCommitted: false);
        }

        if (is_file($storagePath.'/'.self::AUTH_CODE_FAILURE_FLAG)) {
            $this->app['events']->listen('eloquent.created: '.Passport::authCode()::class, static function (): never {
                throw OAuthServerException::serverError('Authorization code issuance failed.');
            });
        }

        McpOAuthRoutes::register(ConsentPreviewController::class);

        Route::middleware('web')->group(static function (): void {
            // The CSRF token a login form would carry.
            Route::get('login', static fn (): string => '<input name="_token" value="'.e(csrf_token()).'">')->name('login');

            // Signs in the user the test created: authentication is the
            // product's, the package only needs a signed-in user.
            Route::post('login', static function (Request $request): RedirectResponse {
                Auth::loginUsingId($request->integer('user_id'));

                return redirect()->intended('/');
            });
        });

        Mcp::web('mcp', HttpFlowMcpServer::class)
            ->withoutMiddleware(AddWwwAuthenticateHeader::class)
            ->middleware([McpChallengeMiddleware::class, McpBearerAuthenticationMiddleware::class]);
    }

    /**
     * Park each server after reading the same grant in ResourceRefreshGrant,
     * after the family repository's initial read and before either CAS.
     */
    private function synchroniseRefreshValidation(string $storagePath): void
    {
        $grantReads = 0;

        $this->app['events']->listen(QueryExecuted::class, static function (QueryExecuted $query) use ($storagePath, &$grantReads): void {
            $participant = request()->header('X-Refresh-Race');

            if (! in_array($participant, ['mcp', 'companion'], true) || ! request()->is('oauth/token')
                || preg_match('/^select \* from ["`]http_flow_grants["`] where /i', $query->sql) !== 1
                || ++$grantReads !== 2) {
                return;
            }

            self::waitForRacePeer($storagePath.'/refresh-arrived-', $participant, $participant === 'mcp' ? 'companion' : 'mcp');
        });
    }

    /**
     * Bring both decisions to the client's metadata lock together. Hold both
     * HTTP responses until both approvals have committed so re-consent can
     * retire the earlier grant before the browser receives its redirect; a
     * double submit has only one decision to commit.
     */
    private function synchroniseConsentValidation(string $storagePath, bool $isHeldUntilCommitted = true): void
    {
        $hasArrived = false;

        $this->app['events']->listen(QueryExecuted::class, static function (QueryExecuted $query) use ($storagePath, &$hasArrived): void {
            $participant = request()->header('X-Consent-Race');

            if ($hasArrived || ! in_array($participant, ['first', 'second'], true)
                || ! in_array(request()->method(), ['POST', 'DELETE'], true) || ! request()->is('oauth/authorize')
                || preg_match('/^select \* from ["`]oauth_clients["`] where /i', $query->sql) !== 1) {
                return;
            }

            $hasArrived = true;
            self::waitForRacePeer($storagePath.'/consent-arrived-', $participant, $participant === 'first' ? 'second' : 'first');
        });

        if (! $isHeldUntilCommitted) {
            return;
        }

        $this->app['events']->listen(McpConsentApprovedEvent::class, static function (McpConsentApprovedEvent $approval) use ($storagePath): void {
            $participant = request()->header('X-Consent-Race');

            if (in_array($participant, ['first', 'second'], true)) {
                self::waitForRacePeer($storagePath.'/consent-committed-', $participant, $participant === 'first' ? 'second' : 'first', $approval->grantId);
            }
        });
    }

    private static function waitForRacePeer(string $prefix, string $participant, string $peer, string $value = ''): void
    {
        file_put_contents($prefix.$participant, $value);
        $peerMarker = $prefix.$peer;
        $deadline = microtime(true) + 5;

        while (! is_file($peerMarker)) {
            if (microtime(true) >= $deadline) {
                throw new RuntimeException('Both HTTP workers must reach the database race barrier.');
            }

            usleep(5_000);
            clearstatcache(true, $peerMarker);
        }
    }
}
