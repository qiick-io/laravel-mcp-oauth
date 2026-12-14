<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use DateTimeInterface;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\QueryException;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository;
use Laravel\Passport\Passport;
use LogicException;
use Qiick\McpOAuth\Actions\RevokeCimdClientsAction;
use Qiick\McpOAuth\Contracts\ClientMetadataDocumentFetcherContract;
use Qiick\McpOAuth\Data\ClientMetadataDocumentData;
use Qiick\McpOAuth\Data\CompanionClientDefinitionData;
use Qiick\McpOAuth\Enums\ClientMetadataFetchStatusEnum;
use Qiick\McpOAuth\Exceptions\ClientMetadataUnavailableException;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;
use Qiick\McpOAuth\Internal\ClientName;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\RedirectUriGuard;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;

/**
 * Resolves a public CIMD identifier to its internal Passport UUID. The client
 * and its validated metadata are written together on Passport's connection.
 *
 * @internal
 */
final class ClientMetadataRegistryService
{
    private const string REGISTRATION_RATE_LIMIT_POLICY = 'mcp-oauth-cimd-registration';

    public function __construct(
        private readonly ConfigRepository $config,
        private readonly Container $container,
        private readonly McpOAuthServer $server,
        private readonly RedirectUriGuard $redirectUriGuard,
        private readonly ClientRepository $clients,
        private readonly CacheRepository $cache,
    ) {}

    /**
     * A CIMD client's internal Passport UUID is never a wire identifier. UUIDs
     * issued by DCR or a product retain their existing semantics.
     */
    public function isRegisteredWireUuid(string $clientId): bool
    {
        return OAuthClientMetadata::query()->where('client_id', $clientId)->whereNull('metadata_document_url')->exists();
    }

    /**
     * @throws ClientMetadataUnavailableException when discovery temporarily fails
     * @throws TooManyRequestsHttpException when the address has reached its daily registration quota
     */
    public function resolve(string $url, bool $canRegister = false, ?string $registrationAddress = null): ?Client
    {
        $companion = $this->server->companionClientFor($url);

        if ($companion !== null) {
            return $this->resolveCompanionClient($companion, $canRegister);
        }

        if (! $this->server->supportsClientIdMetadataDocuments() || ! $this->isIdentifierAllowed($url)) {
            return null;
        }

        $metadata = $this->findMetadata($url);

        if ($metadata?->getAttribute('registration_source') === 'companion') {
            return null;
        }

        $client = $this->findActiveClient($metadata);

        if (($metadata !== null && $client === null) || ($metadata === null && ! $canRegister)) {
            return null;
        }

        if ($this->isFresh($metadata)) {
            return $client !== null && $this->hasAllowedRedirects(self::stringList($client->getAttribute('redirect_uris'))) ? $client : null;
        }

        if ($metadata === null && $this->hasReachedRegistrationCapacity()) {
            throw new ClientMetadataUnavailableException;
        }

        $retryKey = 'mcp-oauth:v1:cimd:'.hash('sha256', $url);
        $minimumSeconds = $this->cacheMinimumSeconds();

        // Reserve the fetch on the application's shared cache. A negative
        // entry holds only a status, even for URLs that never had a client row.
        if (! $this->cache->add($retryKey, ClientMetadataFetchStatusEnum::Unavailable->value, max($minimumSeconds, BoundedPositiveInt::CIMD_TIMEOUT_SECONDS_MAX + 1))) {
            if ($this->cache->get($retryKey) === ClientMetadataFetchStatusEnum::Invalid->value) {
                return null;
            }

            throw new ClientMetadataUnavailableException;
        }

        // A refresh of existing metadata uses the normal authorize or token limits.
        if ($metadata === null && $registrationAddress !== null) {
            $this->reserveRegistration($registrationAddress, $retryKey);
        }

        $etag = $metadata?->getAttribute('metadata_document_etag');
        $response = $this->container->make(ClientMetadataDocumentFetcherContract::class)->fetch($url, is_string($etag) ? $etag : null);

        try {
            /** @var Client|null $resolved Laravel 12 types transaction() as mixed */
            $resolved = Passport::client()->getConnection()->transaction(
                fn (): ?Client => $this->applyFetch($url, $metadata, $response),
                attempts: 3,
            );
        } catch (UniqueConstraintViolationException $exception) {
            // The metadata URL's unique digest serialises concurrent first registrations.
            $winner = $this->findMetadata($url);

            if ($metadata !== null || $winner === null) {
                throw $exception;
            }

            $resolved = $this->isFresh($winner) ? $this->findActiveClient($winner) : null;
        }

        if ($response->status === ClientMetadataFetchStatusEnum::Unavailable) {
            $this->cache->put($retryKey, ClientMetadataFetchStatusEnum::Unavailable->value, $minimumSeconds);

            throw new ClientMetadataUnavailableException;
        }

        if ($resolved === null || ! $this->hasAllowedRedirects(self::stringList($resolved->getAttribute('redirect_uris')))) {
            $this->cache->put($retryKey, ClientMetadataFetchStatusEnum::Invalid->value, $minimumSeconds);

            return null;
        }

        $this->cache->forget($retryKey);

        return $resolved;
    }

    /**
     * A client can revoke its own tokens even during a metadata outage, and
     * while CIMD is switched off: revoking is always safe, and a token that
     * could not be revoked would work again once CIMD is switched back on.
     */
    public function findForRevocation(string $url): ?Client
    {
        if ($this->server->companionClientFor($url) !== null) {
            $metadata = $this->findMetadata($url);

            return $metadata?->getAttribute('registration_source') === 'companion' ? $this->findActiveClient($metadata) : null;
        }

        if (! $this->isIdentifierAllowed($url)) {
            return null;
        }

        $metadata = $this->findMetadata($url);

        return $metadata?->getAttribute('registration_source') === 'companion' ? null : $this->findActiveClient($metadata);
    }

    /** @return list<string> */
    public function companionConfigurationProblems(): array
    {
        if (! $this->server->isCompanionClientEnabled()) {
            return [];
        }

        $definitions = $this->server->companionClientDefinitions();

        if ($definitions === []) {
            return ['mcp-oauth.companion.enabled requires a shipped Companion client definition.'];
        }

        $problems = [];

        try {
            foreach ($definitions as $definition) {
                if (! $this->isCompanionDefinitionAllowed($definition)) {
                    $problems[] = 'Shipped Companion client '.$definition->identifier.' is blocked by the instance host policy.';
                }
            }
        } catch (QueryException) {
            $problems[] = 'The instance host policy for shipped Companion clients could not be read.';
        }

        return $problems;
    }

    private function isCompanionDefinitionAllowed(CompanionClientDefinitionData $definition): bool
    {
        // Shipped callbacks have their own exact list. The instance host
        // blocklist applies to both the identifier and its callbacks.
        return $this->isIdentifierAllowed($definition->identifier) && ! $this->redirectUriGuard->hasBlockedRedirectHost($definition->redirectUris);
    }

    private function resolveCompanionClient(CompanionClientDefinitionData $definition, bool $canRegister): ?Client
    {
        if (! $this->server->isCompanionClientEnabled() || ! $this->isCompanionDefinitionAllowed($definition)) {
            return null;
        }

        $metadata = $this->findMetadata($definition->identifier);
        $client = $this->findActiveClient($metadata);

        if ($this->matchesCompanionDefinition($metadata, $client, $definition)) {
            return $client;
        }

        if (! $canRegister) {
            return null;
        }

        try {
            /** @var Client|null $resolved Laravel 12 types transaction() as mixed */
            $resolved = Passport::client()->getConnection()->transaction(
                fn (): ?Client => $this->persistCompanionClient($definition),
                attempts: 3,
            );

            return $resolved;
        } catch (UniqueConstraintViolationException $collision) {
            $winner = $this->findMetadata($definition->identifier);
            $client = $this->findActiveClient($winner);

            if (! $this->matchesCompanionDefinition($winner, $client, $definition)) {
                throw $collision;
            }

            return $client;
        }
    }

    private function matchesCompanionDefinition(?OAuthClientMetadata $metadata, ?Client $client, CompanionClientDefinitionData $definition): bool
    {
        return $metadata?->getAttribute('registration_source') === 'companion'
            && $metadata->getAttribute('has_per_install_grants') === true
            && $client !== null
            && $client->getAttribute('name') === $definition->name
            && $client->getAttribute('redirect_uris') === $definition->redirectUris
            && $client->getAttribute('grant_types') === McpOAuthServer::supportedGrantTypes()
            && $client->getAttribute('secret') === null;
    }

    /** Materializes the shipped definition on Passport's connection without an outbound request. */
    private function persistCompanionClient(CompanionClientDefinitionData $definition): ?Client
    {
        $metadata = $this->findMetadata($definition->identifier, shouldLock: true);
        $client = $this->findActiveClient($metadata);

        if (($metadata !== null && $client === null) || $this->matchesCompanionDefinition($metadata, $client, $definition)) {
            return $client;
        }

        if ($client === null) {
            $client = $this->clients->createAuthorizationCodeGrantClient($definition->name, $definition->redirectUris, confidential: false);
        } else {
            $this->revokeIssuedCredentials($client, 'companion_definition_changed');
            $client->forceFill([
                'name' => $definition->name,
                'redirect_uris' => $definition->redirectUris,
                'grant_types' => McpOAuthServer::supportedGrantTypes(),
                'secret' => null,
            ])->save();
        }

        $metadata ??= new OAuthClientMetadata([
            'client_id' => $client->getKey(),
            'client_id_issued_at' => now('UTC'),
            'metadata_document_url' => $definition->identifier,
            'metadata_document_url_digest' => self::urlDigest($definition->identifier),
        ]);
        $metadata->fill([
            'registration_source' => 'companion',
            'spec_revision' => $this->server->specRevision(),
            'application_type' => 'native',
            'token_endpoint_auth_method' => 'none',
            'has_per_install_grants' => true,
            'metadata_document' => null,
            'metadata_document_etag' => null,
            'metadata_document_fetched_at' => null,
            'metadata_document_expires_at' => null,
            'metadata_document_status' => null,
            'metadata_document_error' => null,
        ])->save();

        return $client;
    }

    private function isIdentifierAllowed(string $url): bool
    {
        $parsed = $this->redirectUriGuard->parseClientIdentifierUrl($url);

        return $url !== $this->server->resourceIdentifier()
            && $parsed?->normalizedHost !== null
            && ! $this->redirectUriGuard->isHostBlocked($parsed->normalizedHost);
    }

    /**
     * The format-tagged lookup key of a client identifier URL. One format
     * exists, so every row is found by exactly one digest; a row in an
     * unknown format matches nothing (fail closed), and the exact URL is
     * compared after the lookup anyway. A second format must be looked up
     * side by side with this one, and claimed under one canonical digest, so
     * a URL keeps its Passport client while both are in use.
     */
    private static function urlDigest(string $url): string
    {
        return 'sha256:'.hash('sha256', $url);
    }

    private function findMetadata(string $url, bool $shouldLock = false): ?OAuthClientMetadata
    {
        $query = OAuthClientMetadata::query()->where('metadata_document_url_digest', self::urlDigest($url));

        if ($shouldLock) {
            $query->lockForUpdate();
        }

        $metadata = $query->first();

        return $metadata?->getAttribute('metadata_document_url') === $url ? $metadata : null;
    }

    private function findActiveClient(?OAuthClientMetadata $metadata): ?Client
    {
        if ($metadata === null || $metadata->getAttribute('revoked_at') !== null) {
            return null;
        }

        return Passport::client()->newQuery()->whereKey($metadata->getAttribute('client_id'))->where('revoked', false)->first();
    }

    private function isFresh(?OAuthClientMetadata $metadata): bool
    {
        $expiresAt = $metadata?->getAttribute('metadata_document_expires_at');

        return $metadata !== null
            && $metadata->getAttribute('metadata_document_status') === 'valid'
            && $expiresAt instanceof DateTimeInterface
            && $expiresAt > now('UTC');
    }

    private function reserveRegistration(string $address, string $retryKey): void
    {
        $limit = BoundedPositiveInt::require(
            $this->config->get('mcp-oauth.registrations_per_day'),
            'registrations_per_day',
            BoundedPositiveInt::REGISTRATIONS_PER_DAY_MAX,
        );

        $quota = Limit::perDay($limit);

        $quotaKey = 'mcp-oauth:v1:cimd-registration:'.$address;

        if (RateLimiter::increment($quotaKey, decaySeconds: $quota->decaySeconds) > $quota->maxAttempts) {
            $this->cache->forget($retryKey);

            $retryAfter = RateLimiter::availableIn($quotaKey);

            // Draft-ietf-httpapi-ratelimit-headers-12 §2, §3 and §5; the identifier never names the address (§10).
            throw new TooManyRequestsHttpException($retryAfter, headers: [
                'RateLimit-Policy' => sprintf('"%s";q=%d;w=%d', self::REGISTRATION_RATE_LIMIT_POLICY, $quota->maxAttempts, $quota->decaySeconds),
                'RateLimit' => sprintf('"%s";a=0;w=%d', self::REGISTRATION_RATE_LIMIT_POLICY, $retryAfter),
            ]);
        }
    }

    private function hasReachedRegistrationCapacity(): bool
    {
        $capacity = BoundedPositiveInt::require($this->config->get('mcp-oauth.registrations_global_cap'), 'registrations_global_cap', BoundedPositiveInt::REGISTRATIONS_GLOBAL_CAP_MAX);

        return Passport::client()->newQuery()->where('revoked', false)->count() >= $capacity;
    }

    /** @param list<string> $redirectUris */
    private function hasAllowedRedirects(array $redirectUris): bool
    {
        foreach ($redirectUris as $redirectUri) {
            if (! $this->isAllowedRedirectUri($redirectUri)) {
                return false;
            }
        }

        return $redirectUris !== [];
    }

    /** Applies the MCP redirect domain policy to the document's callbacks. */
    private function isAllowedRedirectUri(string $redirectUri): bool
    {
        if (strlen($redirectUri) > 1024 || ! $this->redirectUriGuard->isAcceptableForRegistration($redirectUri)) {
            return false;
        }

        $parsed = $this->redirectUriGuard->parseCanonical($redirectUri);

        if ($parsed->normalizedHost !== null && $this->redirectUriGuard->isHostBlocked($parsed->normalizedHost)) {
            return false;
        }

        if ($parsed->scheme !== 'http' && $parsed->scheme !== 'https') {
            return true;
        }

        $allowedDomains = self::stringList($this->config->get('mcp.redirect_domains', ['*']));

        foreach ($allowedDomains as $domain) {
            if ($domain === '*' || str_starts_with($redirectUri, rtrim($domain, '/').'/')) {
                return true;
            }

            if ($parsed->scheme === 'http' && $this->redirectUriGuard->isLoopbackRedirectUri($redirectUri)
                && in_array(rtrim(Str::after($domain, '://'), '/'), ['localhost', '127.0.0.1', '[::1]'], true)) {
                return true;
            }
        }

        return false;
    }

    private function applyFetch(string $url, ?OAuthClientMetadata $beforeFetch, ClientMetadataDocumentData $response): ?Client
    {
        $metadata = $this->findMetadata($url, shouldLock: true);
        $client = $this->findActiveClient($metadata);

        if ($metadata?->getAttribute('registration_source') === 'companion') {
            return null;
        }

        // Never overwrite a registration or cache entry updated during the HTTP request.
        if ($metadata?->getRawOriginal() !== $beforeFetch?->getRawOriginal()) {
            return $this->isFresh($metadata) ? $client : null;
        }

        if ($metadata !== null && $client === null) {
            return null;
        }

        // An outage never lifts a suspension: only a valid document clears `invalid`.
        if ($response->status === ClientMetadataFetchStatusEnum::Unavailable) {
            if ($metadata?->getAttribute('metadata_document_status') !== 'invalid') {
                $metadata?->update(['metadata_document_status' => 'fetch_failed', 'metadata_document_error' => 'unavailable']);
            }

            return null;
        }

        if ($response->status === ClientMetadataFetchStatusEnum::NotModified && $metadata !== null
            && $metadata->getAttribute('metadata_document_etag') !== null && $metadata->getAttribute('metadata_document') !== null) {
            $this->updateCache($metadata, $response);

            return $client;
        }

        $document = $response->document;
        $validated = $response->status === ClientMetadataFetchStatusEnum::Fetched ? $this->validateDocument($url, $document) : null;

        // A refused fetch (any non-200, wrong type, unparsable or invalid
        // document) only suspends: `invalid` already stops authorize, refresh
        // and /mcp, and the next valid fetch heals it. A host outage must not
        // end every user's grant. Only a changed callback or grant policy, or
        // a document naming another client_id (CIMD draft §6.1), revokes.
        if ($validated === null) {
            if ($client !== null && $response->status === ClientMetadataFetchStatusEnum::Fetched
                && ($document['client_id'] ?? null) !== $url) {
                $this->revokeIssuedCredentials($client, 'metadata_document_client_id_mismatch');
            }

            $metadata?->update([
                'metadata_document_status' => 'invalid',
                'metadata_document_error' => 'invalid_document',
                'metadata_document_etag' => null,
                'metadata_document_expires_at' => null,
            ]);

            return null;
        }

        ['client_name' => $name, 'redirect_uris' => $redirectUris, 'grant_types' => $grantTypes] = $validated;

        if ($client !== null && ($client->getAttribute('redirect_uris') !== $redirectUris || $client->getAttribute('grant_types') !== $grantTypes)) {
            $this->revokeIssuedCredentials($client, 'metadata_document_changed');
        }

        $client ??= $this->clients->createAuthorizationCodeGrantClient($name, $redirectUris, confidential: false);
        $client->forceFill(['name' => $name, 'redirect_uris' => $redirectUris, 'grant_types' => $grantTypes])->save();

        $metadata ??= new OAuthClientMetadata([
            'client_id' => $client->getKey(),
            'registration_source' => 'cimd',
            'spec_revision' => $this->server->specRevision(),
            'token_endpoint_auth_method' => 'none',
            'client_id_issued_at' => now('UTC'),
            'metadata_document_url' => $url,
            'metadata_document_url_digest' => self::urlDigest($url),
        ]);
        $this->updateCache($metadata, $response, ['client_id' => $url, ...$validated]);

        return $client;
    }

    /**
     * A changed callback or grant policy retires credentials issued under the
     * previous one, through the same audited path as the operator sweep, so
     * the product's grant store and the bindings never disagree.
     *
     * @param  'metadata_document_changed'|'metadata_document_client_id_mismatch'|'companion_definition_changed'  $cause
     */
    private function revokeIssuedCredentials(Client $client, string $cause): void
    {
        $clientId = $client->getKey();

        if (! is_string($clientId)) {
            throw new LogicException('MCP OAuth clients need string Passport identifiers.');
        }

        $this->container->make(RevokeCimdClientsAction::class)->revokeLockedClient($clientId, $cause);
    }

    private function cacheMinimumSeconds(): int
    {
        return BoundedPositiveInt::require($this->config->get('mcp-oauth.cimd.cache_min_seconds'), 'cimd.cache_min_seconds', BoundedPositiveInt::CIMD_CACHE_SECONDS_MAX);
    }

    /**
     * @param  array<string, mixed>  $document  only the validated, supported metadata is persisted
     */
    private function updateCache(OAuthClientMetadata $metadata, ClientMetadataDocumentData $response, ?array $document = null): void
    {
        $minimumSeconds = $this->cacheMinimumSeconds();
        $maximumSeconds = BoundedPositiveInt::require($this->config->get('mcp-oauth.cimd.cache_max_seconds'), 'cimd.cache_max_seconds', BoundedPositiveInt::CIMD_CACHE_SECONDS_MAX);
        $freshnessSeconds = $response->maxAgeSeconds;
        $previousEtag = null;

        if ($response->status === ClientMetadataFetchStatusEnum::NotModified) {
            $previousEtag = $metadata->getAttribute('metadata_document_etag');
            $previousFetchedAt = $metadata->getAttribute('metadata_document_fetched_at');
            $previousExpiresAt = $metadata->getAttribute('metadata_document_expires_at');

            if ($freshnessSeconds === null && $previousFetchedAt instanceof DateTimeInterface && $previousExpiresAt instanceof DateTimeInterface) {
                $freshnessSeconds = $previousExpiresAt->getTimestamp() - $previousFetchedAt->getTimestamp();
            }
        }

        // Keep operational registration fields for the minimum interval. A
        // no-store response leaves neither a document body nor a validator.
        $freshnessSeconds = $response->shouldCache ? min($maximumSeconds, max($minimumSeconds, $freshnessSeconds ?? 0)) : $minimumSeconds;
        $fetchedAt = now('UTC');

        $metadata->fill([
            'metadata_document' => $response->shouldCache ? ($document ?? $metadata->getAttribute('metadata_document')) : null,
            'metadata_document_etag' => $response->shouldCache ? ($response->etag ?? $previousEtag) : null,
            'metadata_document_fetched_at' => $fetchedAt,
            'metadata_document_expires_at' => $fetchedAt->copy()->addSeconds($freshnessSeconds),
            'metadata_document_status' => 'valid',
            'metadata_document_error' => null,
        ])->save();
    }

    /**
     * @param  array<string, mixed>  $document
     * @return array{client_name: string, redirect_uris: non-empty-list<string>, grant_types: list<string>}|null
     */
    private function validateDocument(string $url, array $document): ?array
    {
        $authenticationMethods = self::stringList(array_key_exists('token_endpoint_auth_methods_supported', $document) ? $document['token_endpoint_auth_methods_supported'] : ['none']);
        $authenticationMethod = array_key_exists('token_endpoint_auth_method', $document) ? $document['token_endpoint_auth_method'] : 'none';
        $grantTypes = array_values(array_intersect(McpOAuthServer::supportedGrantTypes(), self::stringList($document['grant_types'] ?? ['authorization_code'])));

        if (($document['client_id'] ?? null) !== $url
            || array_key_exists('client_secret', $document) || array_key_exists('client_secret_expires_at', $document)
            || $authenticationMethod !== 'none' || $authenticationMethods !== ['none']
            || ! in_array('authorization_code', $grantTypes, true)
            || ! in_array('code', self::stringList($document['response_types'] ?? ['code']), true)) {
            return null;
        }

        $redirectUris = self::stringList($document['redirect_uris'] ?? null);

        if ($redirectUris === [] || count($redirectUris) > 10 || ! $this->hasAllowedRedirects($redirectUris)) {
            return null;
        }

        $name = $document['client_name'] ?? null;

        // The DCR rule as well (it also refuses an all-space name), so a name
        // of blank letters or marks never renders empty.
        if (! is_string($name) || Str::length($name) > 255 || preg_match('/\A[\p{L}\p{N}\p{P}\p{S}\p{M} ]+\z/u', $name) !== 1
            || ! ClientName::isDisplayable($name)) {
            $name = $this->redirectUriGuard->displayHostOf($url);
        }

        return ['client_name' => $name, 'redirect_uris' => $redirectUris, 'grant_types' => $grantTypes];
    }

    /** @return list<string> */
    private static function stringList(mixed $value): array
    {
        if (! is_array($value) || ! array_is_list($value)) {
            return [];
        }

        foreach ($value as $entry) {
            if (! is_string($entry) || $entry === '') {
                return [];
            }
        }

        return $value;
    }
}
