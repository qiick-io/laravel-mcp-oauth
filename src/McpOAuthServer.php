<?php

declare(strict_types=1);

namespace Qiick\McpOAuth;

use DateInterval;
use Illuminate\Container\Container as ContainerInstance;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Container\Container;
use InvalidArgumentException;
use Laravel\Mcp\Server\Registrar;
use Laravel\Passport\Passport;
use League\Uri\UriString;
use Qiick\McpOAuth\Contracts\AdminSwitchContract;
use Qiick\McpOAuth\Contracts\ClientMetadataDocumentFetcherContract;
use Qiick\McpOAuth\Contracts\ClientMetadataDocumentSwitchContract;
use Qiick\McpOAuth\Contracts\CompanionSwitchContract;
use Qiick\McpOAuth\Contracts\RevocationSwitchContract;
use Qiick\McpOAuth\Data\CompanionClientDefinitionData;
use Qiick\McpOAuth\Data\ProtectedResourceDefinitionData;
use Qiick\McpOAuth\Exceptions\InvalidMcpOAuthConfigException;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Services\ManagedSigningKeysService;
use SensitiveParameter;
use SensitiveParameterValue;
use Throwable;

/**
 * Whether OAuth for the product's MCP endpoint is on, ready, and which resource
 * tokens are issued for. Issuer and resource always come from APP_URL.
 *
 * @api
 */
final class McpOAuthServer
{
    public const string WIRE_SCOPE = Registrar::OAUTH_SCOPE;

    private readonly SensitiveParameterValue $config;

    private readonly SensitiveParameterValue $container;

    /** @var array<string, ProtectedResourceDefinitionData> Product resources registered during bootstrap */
    private array $registeredResources = [];

    /** @var array<string, CompanionClientDefinitionData> First-party identifiers reserved during bootstrap */
    private array $companionClients = [];

    /** Reserves a first-party identifier without accessing storage or the network. */
    public function registerCompanionClient(CompanionClientDefinitionData $definition): void
    {
        if (isset($this->companionClients[$definition->identifier]) || $definition->identifier === $this->resourceIdentifier()) {
            throw new InvalidArgumentException('Companion client requires an identifier distinct from existing clients and the MCP resource.');
        }

        $this->companionClients[$definition->identifier] = $definition;
    }

    /** @internal The reservation remains when the administrator disables Companion. */
    public function companionClientFor(string $identifier): ?CompanionClientDefinitionData
    {
        return $this->companionClients[$identifier] ?? null;
    }

    /**
     * @internal
     *
     * @return array<string, CompanionClientDefinitionData> Definitions keyed by client identifier.
     */
    public function companionClientDefinitions(): array
    {
        return $this->companionClients;
    }

    /** @internal Applies only to first-party Companion identities. */
    public function isCompanionClientEnabled(): bool
    {
        return $this->productSwitch(CompanionSwitchContract::class, 'mcp-oauth.companion.enabled', false);
    }

    /** @internal RFC 7009 revocation: the product setting, else `revocation_enabled`. */
    public function isRevocationEnabled(): bool
    {
        return $this->productSwitch(RevocationSwitchContract::class, 'mcp-oauth.revocation_enabled', true);
    }

    /**
     * The product's bound admin setting, resolved on every read; unbound, the config default.
     * A binding that throws reads as `$default`, the safe state of that switch.
     *
     * @param  class-string<CompanionSwitchContract|RevocationSwitchContract>  $contract
     */
    private function productSwitch(string $contract, string $configKey, bool $default): bool
    {
        $container = $this->currentContainer();

        if ($container === null || ! $container->bound($contract)) {
            return filter_var($this->config()->get($configKey, $default), FILTER_VALIDATE_BOOLEAN);
        }

        try {
            $switch = $container->make($contract);

            return $switch instanceof $contract ? $switch->isEnabled() : $default;
        } catch (Throwable) {
            return $default;
        }
    }

    /**
     * The grants the token endpoint accepts and the metadata advertises.
     * Methods, not constants: pcov never covers a constant, so mutation
     * could not test the values.
     *
     * @return list<string>
     */
    public static function supportedGrantTypes(): array
    {
        return ['authorization_code', 'refresh_token'];
    }

    /**
     * @return list<string>
     */
    public static function supportedCodeChallengeMethods(): array
    {
        return ['S256'];
    }

    /** Derives the event user or actor identifier and JWT subject from a known Passport user key. */
    public static function userPseudonym(#[SensitiveParameter] string|int $passportUserIdentifier): string
    {
        return PassportUserIdentifier::pseudonym((string) $passportUserIdentifier);
    }

    /**
     * Resolve the server from the container: the constructor is not part of
     * the public API, and its test-only parameters may change.
     *
     * @internal
     *
     * @param  ?AdminSwitchContract  $adminSwitch  a fixed switch for tests; null (the
     *                                             provider's choice) resolves the product binding on every read
     */
    public function __construct(
        #[SensitiveParameter] ConfigRepository $config,
        private readonly ?AdminSwitchContract $adminSwitch = null,
        private readonly bool $skipUnixKeyModes = PHP_OS_FAMILY === 'Windows',
        #[SensitiveParameter] ?Container $container = null,
    ) {
        $this->config = new SensitiveParameterValue($config);
        $this->container = new SensitiveParameterValue($container);
    }

    private function config(): ConfigRepository
    {
        /** @var ConfigRepository $config */
        $config = $this->config->getValue();

        return $config;
    }

    private function container(): ?Container
    {
        /** @var Container|null $container */
        $container = $this->container->getValue();

        return $container;
    }

    /**
     * Whether the product declared its MCP flag (`mcp_enabled` not null). Until
     * it does the package stays inert: no adapter check, no Passport changes,
     * no managed keys. Read from config, never from the admin setting.
     *
     * @internal
     */
    public function hasProductMcpFlag(): bool
    {
        return $this->productMcpFlag() !== null;
    }

    /**
     * The admin setting as mcp-oauth:check reports it. An unbound switch keeps OAuth off.
     *
     * @return 'unbound (off)'|'on'|'off'|'unreadable'
     *
     * @internal
     */
    public function adminSwitchState(): string
    {
        try {
            $adminSwitch = $this->adminSwitch();

            if ($adminSwitch === null) {
                return 'unbound (off)';
            }

            return $adminSwitch->isEnabled() ? 'on' : 'off';
        } catch (Throwable) {
            return 'unreadable';
        }
    }

    /**
     * Resolved on every read, like the CIMD switch, so a scoped or per-request
     * binding is honoured and a throwing factory stays inside the caller's
     * exception boundary. Null means the product has not bound one.
     */
    private function adminSwitch(): ?AdminSwitchContract
    {
        if ($this->adminSwitch !== null) {
            return $this->adminSwitch;
        }

        $container = $this->currentContainer();

        if ($container === null || ! $container->bound(AdminSwitchContract::class)) {
            return null;
        }

        return $container->make(AdminSwitchContract::class);
    }

    /**
     * The container of the current request. This server is a singleton built at boot, and a
     * long-lived worker (Octane) runs each request in its own container, so the switches are
     * resolved from the current instance, never from the boot container kept here.
     */
    private function currentContainer(): ?Container
    {
        return $this->container() === null ? null : ContainerInstance::getInstance();
    }

    public function isEnabled(): bool
    {
        return $this->hasAbsoluteIssuer() && $this->isConfiguredEnabled();
    }

    /** Whether the administrator and the product have allowed OAuth, independent of issuer readiness. */
    public function isConfiguredEnabled(): bool
    {
        // A bound product setting supplies the effective choice, including the product default.
        try {
            if ($this->adminSwitch()?->isEnabled() !== true) {
                return false;
            }
        } catch (Throwable) {
            return false;
        }

        return $this->isProductMcpEnabled();
    }

    public function hasPassportKeys(): bool
    {
        return match ($this->passportKeySource()) {
            'managed' => $this->hasManagedPassportKeys(),
            'env' => $this->hasConfiguredKey('private') && $this->hasConfiguredKey('public'),
            'file' => $this->keyFileIsUsable(Passport::keyPath('oauth-private.key'))
                && $this->keyFileIsUsable(Passport::keyPath('oauth-public.key')),
        };
    }

    /**
     * A partial external configuration is authoritative and fails closed.
     *
     * @return 'env'|'file'|'managed'
     *
     * @internal
     */
    public function passportKeySource(): string
    {
        if ($this->hasConfiguredKey('private') || $this->hasConfiguredKey('public')) {
            return 'env';
        }

        if ($this->container() === null || Passport::$keyPath !== null
            || self::hasKeyFile('oauth-private.key') || self::hasKeyFile('oauth-public.key')) {
            return 'file';
        }

        return 'managed';
    }

    /** @param 'private'|'public' $type */
    private function hasConfiguredKey(string $type): bool
    {
        $configuredKey = $this->config()->get("passport.{$type}_key");

        return is_string($configuredKey) && $configuredKey !== '';
    }

    private static function hasKeyFile(string $name): bool
    {
        $path = Passport::keyPath($name);

        // A broken secret mount must fail closed instead of creating another issuer key.
        return file_exists($path) || is_link($path);
    }

    private function hasManagedPassportKeys(): bool
    {
        // Never provision an issuer key for a product that has not wired the package.
        if (! $this->hasProductMcpFlag()) {
            return false;
        }

        try {
            // Public keys, so an MCP request shares one key ring read without the private key.
            return $this->container()?->make(ManagedSigningKeysService::class)->publicKeys() !== [];
        } catch (Throwable) {
            return false;
        }
    }

    public function isReady(): bool
    {
        return $this->isEnabled() && $this->hasPassportKeys();
    }

    /**
     * The issuer is an HTTPS origin. Allow HTTP only for local development on
     * localhost, 127.0.0.1 and [::1]. RFC 8414 metadata uses the configured
     * origin, with a usable port if specified, and no path, userinfo, query or fragment.
     */
    public function hasAbsoluteIssuer(): bool
    {
        try {
            $issuerParts = UriString::parse($this->issuer());
        } catch (Throwable) {
            return false;
        }

        $scheme = strtolower((string) $issuerParts['scheme']);
        $host = strtolower((string) $issuerParts['host']);

        return ($scheme === 'https' || ($scheme === 'http' && in_array($host, ['localhost', '127.0.0.1', '[::1]'], true)))
            && $host !== ''
            && ($issuerParts['port'] === null || $this->hasPlainPort($issuerParts['port']))
            && $issuerParts['user'] === null
            // Origin only: every endpoint is the issuer plus /oauth/…, and the
            // package mounts its routes at the root (issuer() drops a final /).
            && (string) $issuerParts['path'] === ''
            && $issuerParts['query'] === null
            && $issuerParts['fragment'] === null;
    }

    /**
     * A port from 1 to 65535, written as digits only: League parses ports
     * with FILTER_VALIDATE_INT, which also takes `+80`, and every advertised
     * endpoint would then carry `:+80`.
     */
    private function hasPlainPort(int $port): bool
    {
        // The authority alone: scheme://authority, up to the first / ? or #.
        preg_match('#^[^:/?\#]+://([^/?\#]*)#', $this->issuer(), $issuerMatch);

        return $port >= 1 && $port <= 65_535 && str_ends_with($issuerMatch[1] ?? '', ':'.$port);
    }

    /**
     * The Passport keys parse, form one pair, and suit the signer league uses
     * for access tokens (RS256: RSA of at least 2048 bits), read the way
     * Passport reads them (env PEM with `\n` escapes, else the key files). Parses both keys,
     * so it runs where an admin switches OAuth on, not on every request:
     * hasPassportKeys() stays the cheap per-request check.
     */
    public function hasUsablePassportKeyPair(): bool
    {
        if ($this->passportKeySource() === 'managed') {
            return $this->hasManagedPassportKeys();
        }

        // Missing keys read as empty material or an absent file: both fail to parse.
        $privateKey = openssl_pkey_get_private($this->passportKeyMaterial('private'));
        $publicKey = openssl_pkey_get_public($this->passportKeyMaterial('public'));

        if ($privateKey === false || $publicKey === false) {
            return false;
        }

        // A parsed key always has details; is_array() only narrows the type.
        $privateKeyDetails = openssl_pkey_get_details($privateKey);
        $publicKeyDetails = openssl_pkey_get_details($publicKey);

        return is_array($privateKeyDetails) && is_array($publicKeyDetails)
            && $privateKeyDetails['type'] === OPENSSL_KEYTYPE_RSA
            && $privateKeyDetails['bits'] >= 2_048
            && $privateKeyDetails['key'] === $publicKeyDetails['key'];
    }

    public function issuer(): string
    {
        $appUrl = $this->config()->get('app.url');

        return rtrim(is_string($appUrl) ? $appUrl : '', '/');
    }

    public function resourceIdentifier(): string
    {
        return $this->issuer().'/'.$this->mcpPath();
    }

    /**
     * RFC 8707 resource check. The path is compared byte for byte; scheme
     * and host are case-insensitive (RFC 3986 §6.2.2.1), and the MCP spec
     * says implementations SHOULD accept them in upper case. One trailing
     * slash names the same resource (RFC 9728 §3.1); more does not.
     */
    public function acceptsResource(mixed $resource): bool
    {
        if (! is_string($resource)) {
            return false;
        }

        return $this->normalizeResourceForComparison($resource)
            === $this->lowercaseSchemeAndAuthority($this->resourceIdentifier());
    }

    public function protectedResourceMetadataUrl(): string
    {
        return $this->issuer().'/.well-known/oauth-protected-resource/'.$this->mcpPath();
    }

    /** Registers an additional resource and its Passport scope during application boot. */
    public function registerResource(ProtectedResourceDefinitionData $resource): void
    {
        $issuerPrefix = $this->issuer().'/';
        $identifier = $resource->identifier;
        // The `resource` parameter clients send back must fit the columns that store it.
        $maximumIdentifierLength = 512;
        $resourcePath = substr($identifier, strlen($issuerPrefix));

        if (! str_starts_with($identifier, $issuerPrefix) || strlen($identifier) > $maximumIdentifierLength
            || preg_match('~\A[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*\z~', $resourcePath) !== 1
            || $this->acceptsResource($identifier) || isset($this->registeredResources[$identifier])) {
            throw new InvalidArgumentException('A protected resource needs a distinct canonical path under the issuer.');
        }

        // The authorization code carries scope identifiers. One scope per
        // audience keeps its allowlist unambiguous before the token is bound.
        if (isset($this->scopeDescriptions()[$resource->scope])) {
            throw new InvalidArgumentException('A protected resource needs a distinct wire scope.');
        }

        $this->registeredResources[$identifier] = $resource;
        Passport::tokensCan($this->scopeDescriptions());
    }

    /** @return array<string, ProtectedResourceDefinitionData> Additional resources keyed by their exact identifier */
    public function registeredResources(): array
    {
        return $this->registeredResources;
    }

    /** @internal Matches a wire resource and returns its canonical, registered spelling. */
    public function registeredResourceFor(string $identifier): ?ProtectedResourceDefinitionData
    {
        $normalized = $this->normalizeResourceForComparison($identifier);

        foreach ($this->registeredResources as $resource) {
            if ($normalized === $this->lowercaseSchemeAndAuthority($resource->identifier)) {
                return $resource;
            }
        }

        return null;
    }

    /**
     * The MCP authorization spec revision this server implements, a
     * `YYYY-MM-DD` date. Fails closed on anything else rather than stamp a
     * client row with a revision nobody can compare.
     *
     * @throws InvalidMcpOAuthConfigException
     */
    public function specRevision(): string
    {
        $specRevision = $this->config()->get('mcp-oauth.spec_revision');

        if (! is_string($specRevision)
            || preg_match('/^(\d{4})-(\d{2})-(\d{2})\z/', $specRevision, $dateParts) !== 1
            || ! checkdate((int) $dateParts[2], (int) $dateParts[3], (int) $dateParts[1])) {
            throw InvalidMcpOAuthConfigException::invalidSpecRevision();
        }

        return $specRevision;
    }

    /**
     * RFC 7009 endpoint, or null when revocation is off ({@see isRevocationEnabled()}):
     * then `oauth/revoke` answers 404 and the metadata does not advertise it.
     * Read per request, so an administrator's change applies without a deploy.
     */
    public function revocationEndpointUrl(): ?string
    {
        if (! $this->isRevocationEnabled()) {
            return null;
        }

        return $this->issuer().'/oauth/revoke';
    }

    /** Whether this issuer actually has a handler for a CIMD URL client ID. */
    public function supportsClientIdMetadataDocuments(): bool
    {
        return $this->clientMetadataDocumentReadinessProblems() === [];
    }

    /**
     * The same activation checks gate discovery, credential use and the operator report.
     *
     * @return list<string>
     *
     * @internal
     */
    public function clientMetadataDocumentReadinessProblems(): array
    {
        $container = $this->container();

        if ($container === null) {
            return ['The product service container is unavailable.'];
        }

        $problems = [];

        if (! $container->bound(ClientMetadataDocumentSwitchContract::class)) {
            $problems[] = 'Bind ClientMetadataDocumentSwitchContract to the product admin setting.';
        }

        if ($this->config()->get('mcp-oauth.cimd.consent_displays_metadata_document_host') !== true) {
            $problems[] = 'Declare that the product consent page displays metadataDocumentHost.';
        }

        if (! $container->bound(ClientMetadataDocumentFetcherContract::class)) {
            $problems[] = 'Bind ClientMetadataDocumentFetcherContract to the guarded fetcher.';
        }

        if ($problems !== []) {
            return $problems;
        }

        try {
            return ContainerInstance::getInstance()->make(ClientMetadataDocumentSwitchContract::class)->isEnabled()
                ? []
                : ['CIMD is disabled by the product admin setting.'];
        } catch (Throwable) {
            return ['The product CIMD admin setting could not be read.'];
        }
    }

    /**
     * RFC 8414 authorization server metadata, served at the root and nested
     * well-known paths. Every URL comes from the issuer (APP_URL), never the
     * request Host, and only what is switched on is advertised.
     *
     * @return array<string, mixed>
     */
    public function authorizationServerMetadata(): array
    {
        $issuer = $this->issuer();
        $revocationEndpointUrl = $this->revocationEndpointUrl();
        // Passport clients authenticate with a secret in Basic or the body; DCR clients with none.
        $clientAuthenticationMethods = ['none', 'client_secret_basic', 'client_secret_post'];

        $metadata = [
            'issuer' => $issuer,
            'authorization_endpoint' => $issuer.'/oauth/authorize',
            'token_endpoint' => $issuer.'/oauth/token',
            'registration_endpoint' => $issuer.'/oauth/register',
            'revocation_endpoint' => $revocationEndpointUrl,
            'scopes_supported' => array_keys($this->scopeDescriptions()),
            'response_types_supported' => ['code'],
            'grant_types_supported' => self::supportedGrantTypes(),
            'code_challenge_methods_supported' => self::supportedCodeChallengeMethods(),
            'token_endpoint_auth_methods_supported' => $clientAuthenticationMethods,
            'revocation_endpoint_auth_methods_supported' => $clientAuthenticationMethods,
            'authorization_response_iss_parameter_supported' => true,
        ];

        if ($revocationEndpointUrl === null) {
            unset($metadata['revocation_endpoint'], $metadata['revocation_endpoint_auth_methods_supported']);
        }

        if ($this->supportsClientIdMetadataDocuments()) {
            $metadata['client_id_metadata_document_supported'] = true;
        }

        if ($this->passportKeySource() === 'managed') {
            $metadata['jwks_uri'] = $issuer.'/oauth/jwks';
        }

        return $metadata;
    }

    /**
     * RFC 9728 metadata of the MCP endpoint, one document for the root and
     * the nested well-known path. Bearer tokens go in the Authorization
     * header only.
     *
     * @return array<string, mixed>
     */
    public function protectedResourceMetadata(?ProtectedResourceDefinitionData $resource = null): array
    {
        return [
            'resource' => $resource->identifier ?? $this->resourceIdentifier(),
            'authorization_servers' => [$this->issuer()],
            'scopes_supported' => [$resource->scope ?? self::WIRE_SCOPE],
            'bearer_methods_supported' => ['header'],
        ];
    }

    /**
     * @return array<string, string>
     */
    public function scopeDescriptions(): array
    {
        $descriptions = [
            self::WIRE_SCOPE => 'Use the MCP server with the access the user grants',
        ];

        foreach ($this->registeredResources as $resource) {
            $descriptions[$resource->scope] = 'Use the protected resource with the access the user grants';
        }

        return $descriptions;
    }

    public function accessTokenLifetime(): DateInterval
    {
        return new DateInterval(sprintf(
            'PT%dM',
            BoundedPositiveInt::require(
                $this->config()->get('mcp-oauth.access_token_ttl_minutes'),
                'access_token_ttl_minutes',
                BoundedPositiveInt::ACCESS_TOKEN_TTL_MINUTES_MAX,
            ),
        ));
    }

    public function refreshTokenLifetime(): DateInterval
    {
        return new DateInterval(sprintf(
            'P%dD',
            BoundedPositiveInt::require(
                $this->config()->get('mcp-oauth.refresh_token_ttl_days'),
                'refresh_token_ttl_days',
                BoundedPositiveInt::REFRESH_TOKEN_TTL_DAYS_MAX,
            ),
        ));
    }

    private function mcpPath(): string
    {
        $path = $this->config()->get('mcp-oauth.mcp_path', 'mcp');
        $trimmedPath = is_string($path) ? trim($path, '/') : '';

        // An empty or slash-only path would make the resource the bare origin.
        return $trimmedPath !== '' ? $trimmedPath : 'mcp';
    }

    private function normalizeResourceForComparison(string $uri): string
    {
        $withoutTrailingSlash = str_ends_with($uri, '/') ? substr($uri, 0, -1) : $uri;

        return $this->lowercaseSchemeAndAuthority($withoutTrailingSlash);
    }

    /**
     * Everything before the path: an absolute URI's scheme and authority.
     * Userinfo is lowered too, which is harmless: the resource identifier
     * has none, so a candidate carrying one never matches.
     */
    private function lowercaseSchemeAndAuthority(string $uri): string
    {
        return preg_replace_callback(
            '#^[^/]*//[^/?\#]*#',
            static fn (array $schemeAndAuthority): string => strtolower($schemeAndAuthority[0]),
            $uri,
        ) ?? $uri;
    }

    /**
     * The product's own MCP flag, parsed (gate 3).
     *
     * @internal
     */
    public function isProductMcpEnabled(): bool
    {
        $mcpEnabled = $this->productMcpFlag();

        if ($mcpEnabled instanceof \Closure) {
            return self::isExplicitlyTrue($mcpEnabled());
        }

        // An empty key names no config entry, so it reads the `false` default.
        if (is_string($mcpEnabled)) {
            return self::isExplicitlyTrue($this->config()->get($mcpEnabled, false));
        }

        // Null / unset: gate 3 fails closed (OAuth cannot be on).
        return $mcpEnabled === true;
    }

    /**
     * Product providers can bind the flag after the package registers, so
     * check the retired switches before reading or evaluating that flag.
     */
    private function productMcpFlag(): mixed
    {
        return RetiredEnvironmentGuard::presentPublishedKeys($this->config()) === []
            && RetiredEnvironmentGuard::presentVariables($this->config()) === []
            ? $this->config()->get('mcp-oauth.mcp_enabled')
            : null;
    }

    /**
     * Parsed, never cast: `(bool) 'off'` is true. Only a recognised true value
     * (true, 1, '1', 'true', 'on', 'yes') counts; anything else is off.
     */
    private static function isExplicitlyTrue(mixed $value): bool
    {
        return (is_bool($value) || is_int($value) || is_string($value))
            && filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE) === true;
    }

    /**
     * @param  'private'|'public'  $keyType
     */
    private function passportKeyMaterial(string $keyType): string
    {
        $envKey = $this->config()->get("passport.{$keyType}_key");

        return is_string($envKey) && $envKey !== ''
            ? str_replace('\\n', "\n", $envKey)
            : 'file://'.Passport::keyPath("oauth-{$keyType}.key");
    }

    private function keyFileIsUsable(string $path): bool
    {
        if (! is_readable($path)) {
            return false;
        }

        if ($this->skipUnixKeyModes) {
            return true;
        }

        $permissions = decoct(fileperms($path) & 0777);

        return in_array($permissions, ['400', '440', '600', '640', '660'], true);
    }
}
