<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Laravel;

use Illuminate\Contracts\Foundation\Application;
use Laravel\Passport\Bridge\AccessTokenRepository;
use Laravel\Passport\PassportServiceProvider;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\ResourceServer;
use Qiick\McpOAuth\Bridge\ManagedPassportCryptKey;
use Qiick\McpOAuth\Bridge\McpResourceServer;
use Qiick\McpOAuth\Bridge\PassportBearerValidator;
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

    /**
     * Passport's ResourceServer serves `auth:api` and refuses MCP tokens; the
     * package's McpResourceServer accepts only those, as RFC 9068 tokens.
     * With MCP OAuth off, both are Passport's default.
     */
    protected function registerResourceServer(): void
    {
        $this->app->singleton(ResourceServer::class, function (Application $app): ResourceServer {
            $publicKey = $this->makeCryptKey('public');

            return new ResourceServer($app->make(AccessTokenRepository::class), $publicKey, $this->makeValidator($app, $publicKey, null));
        });
        $this->app->singleton(McpResourceServer::class, function (Application $app): McpResourceServer {
            $publicKey = $this->makeCryptKey('public');
            $issuer = $app->make(McpOAuthServer::class)->issuer();

            return new McpResourceServer($app->make(AccessTokenRepository::class), $publicKey, $this->makeValidator($app, $publicKey, $issuer));
        });
    }

    private function makeValidator(Application $app, CryptKey $publicKey, ?string $issuer): ?PassportBearerValidator
    {
        if (config('mcp-oauth.enabled') !== true) {
            return null;
        }

        return new PassportBearerValidator(
            $app->make(AccessTokenRepository::class),
            $app->make(ManagedSigningKeysService::class),
            $this->useManagedKeys() ? null : $publicKey,
            $issuer,
        );
    }

    private function useManagedKeys(): bool
    {
        return config('mcp-oauth.enabled') === true && $this->app->make(McpOAuthServer::class)->passportKeySource() === 'managed';
    }
}
