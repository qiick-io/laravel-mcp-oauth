<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Tests\Support;

use Illuminate\Foundation\Application;
use Laravel\Mcp\Server\McpServiceProvider;
use Laravel\Passport\PassportServiceProvider;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Laravel\McpOAuthServiceProvider;
use Qiick\McpOAuth\Testing\FakeGrantStore;

/**
 * Boots the package together with Passport so route registration and grant
 * wiring can be asserted against a real PassportServiceProvider.
 */
class PassportBootedTestCase extends PackageTestCase
{
    /**
     * @param  Application  $app
     * @return list<class-string>
     */
    protected function getPackageProviders($app): array
    {
        return [
            McpOAuthServiceProvider::class,
            PassportServiceProvider::class,
            McpServiceProvider::class,
        ];
    }

    /**
     * @param  Application  $app
     */
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        // FamilyRevokingRefreshTokenRepository needs GrantStoreContract when Passport
        // resolves the AuthorizationServer.
        $app->singleton(GrantStoreContract::class, static fn (): FakeGrantStore => new FakeGrantStore(TestGrantCeiling::seedGrant(...)));
    }
}
