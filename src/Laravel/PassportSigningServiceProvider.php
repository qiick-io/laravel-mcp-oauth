<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Laravel;

use Illuminate\Contracts\Foundation\Application;
use Laravel\Passport\Bridge\AccessTokenRepository;
use Laravel\Passport\PassportServiceProvider;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\ResourceServer;
use Qiick\McpOAuth\Bridge\ManagedPassportBearerValidator;
use Qiick\McpOAuth\Bridge\ManagedPassportCryptKey;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Services\ManagedSigningKeysService;

/**
 * Reuses Passport's server factories and substitutes only their key source and verification.
 *
 * @internal
 */
final class PassportSigningServiceProvider extends PassportServiceProvider
{
    public function register(): void
    {
        $this->registerAuthorizationServer();
        $this->registerResourceServer();
    }

    /** @param 'private'|'public' $type */
    protected function makeCryptKey(string $type): CryptKey
    {
        if (! $this->useManagedKeys()) {
            return parent::makeCryptKey($type);
        }

        return new ManagedPassportCryptKey($this->app->make(ManagedSigningKeysService::class), $type);
    }

    protected function registerResourceServer(): void
    {
        $this->app->singleton(ResourceServer::class, function (Application $app): ResourceServer {
            $repository = $app->make(AccessTokenRepository::class);

            return new ResourceServer(
                $repository,
                $this->makeCryptKey('public'),
                $this->useManagedKeys() ? $app->make(ManagedPassportBearerValidator::class) : null,
            );
        });
    }

    private function useManagedKeys(): bool
    {
        return config('mcp-oauth.enabled') === true && $this->app->make(McpOAuthServer::class)->passportKeySource() === 'managed';
    }
}
