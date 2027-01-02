<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Laravel\Passport\Passport;

/**
 * Whether a Passport user key names one person, the precondition of export
 * and erasure. A user key is unique only within a Laravel user provider, and
 * Passport records the provider on the client: a client without one serves
 * whichever guard authenticates. The package does not guess: it attributes
 * credentials only when every Passport client serves the subject provider
 * (`mcp-oauth.subject_provider`, else `auth.guards.api.provider`), and a
 * providerless client only when that provider is the only one configured.
 * Provider names are compared in PHP, byte for byte: the column's collation
 * may fold case.
 *
 * @internal
 */
final readonly class SubjectAttribution
{
    public function __construct(private ConfigRepository $config) {}

    /**
     * What stops attribution, each with its fix; empty when there is nothing.
     *
     * @return list<string>
     */
    public function problems(): array
    {
        $subjectProvider = $this->subjectProvider();
        /** @var array<string, mixed> $configuredProviders */
        $configuredProviders = (array) $this->config->get('auth.providers', []);

        if ($subjectProvider === null) {
            return ['No user provider names the people to export and erase: set mcp-oauth.subject_provider (MCP_OAUTH_SUBJECT_PROVIDER) or auth.guards.api.provider.'];
        }

        if (! array_key_exists($subjectProvider, $configuredProviders)) {
            return ["The subject provider [{$subjectProvider}] is not one of auth.providers: correct mcp-oauth.subject_provider."];
        }

        $client = Passport::client();
        // The primary, as the subject queries read it: a replica may lag behind.
        $clients = $client->getConnection()->table($client->getTable())->useWritePdo();
        $keyName = $client->getKeyName();
        $otherProviders = [];

        // Every stored value, not DISTINCT: a case-folding collation would merge them. Read a page
        // of clients at a time; only the distinct other names, a handful, are kept.
        foreach ((clone $clients)->whereNotNull('provider')->select([$keyName, 'provider'])->lazyById(KeysetPages::current()->rowsPerPage, $keyName) as $namedClient) {
            /** @var object{provider: string} $namedClient */
            $provider = $namedClient->provider;

            // Strict: names compare as exact strings, never as numbers.
            if ($provider !== $subjectProvider && ! in_array($provider, $otherProviders, true)) {
                $otherProviders[] = $provider;
            }
        }
        $problems = [];

        if ($otherProviders !== []) {
            $problems[] = 'Passport clients serve other user providers ['.implode(', ', $otherProviders)."] than [{$subjectProvider}]: the same user key may be another person there. Keep only clients of [{$subjectProvider}] in this Passport database, or export and erase those people outside this package.";
        }

        if (count($configuredProviders) > 1 && (clone $clients)->whereNull('provider')->exists()) {
            $problems[] = 'Passport clients without a provider serve whichever guard authenticates, and '.count($configuredProviders)." user providers are configured: set oauth_clients.provider to [{$subjectProvider}] on each of them.";
        }

        return $problems;
    }

    /**
     * Whether a client without a provider serves the subject provider: only
     * when it is the one user provider configured. Operator contract: a
     * product that changes that provider first revokes or prunes the Passport
     * tokens issued under the old one, which no row can tell apart.
     */
    public function allowsProviderlessClients(): bool
    {
        return count((array) $this->config->get('auth.providers', [])) === 1;
    }

    public function subjectProvider(): ?string
    {
        $subjectProvider = $this->config->get('mcp-oauth.subject_provider') ?? $this->config->get('auth.guards.api.provider');

        return is_string($subjectProvider) && $subjectProvider !== '' ? $subjectProvider : null;
    }
}
