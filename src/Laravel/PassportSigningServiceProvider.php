<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Laravel;

use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Contracts\Foundation\Application;
use Laravel\Passport\Bridge\AccessTokenRepository;
use Laravel\Passport\Bridge\ClientRepository;
use Laravel\Passport\Bridge\ScopeRepository;
use Laravel\Passport\Passport;
use Laravel\Passport\PassportServiceProvider;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\ResourceServer;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use Qiick\McpOAuth\Bridge\ManagedPassportCryptKey;
use Qiick\McpOAuth\Bridge\McpResourceServer;
use Qiick\McpOAuth\Bridge\PassportBearerValidator;
use Qiick\McpOAuth\Bridge\ProtectedPassportCryptKey;
use Qiick\McpOAuth\Internal\TokenEncryptionKeyService;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Services\ManagedSigningKeysService;

/**
 * Reuses Passport's grant configuration with the package's token keys and verification.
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

    protected function makeAuthorizationServer(?ResponseTypeInterface $responseType = null): AuthorizationServer
    {
        if (! $this->app->make(McpOAuthServer::class)->hasProductMcpFlag()) {
            return parent::makeAuthorizationServer($responseType);
        }

        // League takes the token key in its constructor and passes it to grants
        // and responses. Passport's factory hardcodes a string at that seam.
        $server = new AuthorizationServer(
            $this->app->make(ClientRepository::class),
            $this->app->make(AccessTokenRepository::class),
            $this->app->make(ScopeRepository::class),
            $this->makeCryptKey('private'),
            TokenEncryptionKeyService::resolve($this->app->make(Encrypter::class)),
            $responseType ?? Passport::$authorizationServerResponseType,
        );
        $server->setDefaultScope(Passport::$defaultScope);
        // Passport::$revokeRefreshTokenAfterUse is deliberately not passed: League rotates by
        // default. Every MCP client is public, so OAuth 2.1 and RFC 9700 §2.2.2 require
        // rotation, and reuse detection runs only on a rotated token. mcp-oauth:check
        // fails when the static asks for the opposite.

        return $server;
    }

    /** @param 'private'|'public' $type */
    protected function makeCryptKey(string $type): CryptKey
    {
        if (! $this->useManagedKeys()) {
            return new ProtectedPassportCryptKey(parent::makeCryptKey($type));
        }

        return new ManagedPassportCryptKey($this->app->make(ManagedSigningKeysService::class), $type);
    }

    /**
     * Passport's ResourceServer serves `auth:api` and refuses MCP tokens; the
     * package's McpResourceServer verifies those for `/mcp` and revocation.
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

    /** Always, with MCP OAuth off too: tokens issued while it was on must stay off `auth:api`. */
    private function makeValidator(Application $app, CryptKey $publicKey, ?string $issuer): PassportBearerValidator
    {
        return new PassportBearerValidator(
            $app->make(AccessTokenRepository::class),
            $app->make(ManagedSigningKeysService::class),
            $this->useManagedKeys() ? null : $publicKey,
            $issuer,
        );
    }

    private function useManagedKeys(): bool
    {
        $mcpOAuthServer = $this->app->make(McpOAuthServer::class);

        return $mcpOAuthServer->hasProductMcpFlag() && $mcpOAuthServer->passportKeySource() === 'managed';
    }
}
