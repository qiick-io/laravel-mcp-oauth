<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use DateTimeInterface;
use Illuminate\Contracts\Pagination\LengthAwarePaginator;
use Illuminate\Database\Eloquent\Builder;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\BlockedRedirectHostData;
use Qiick\McpOAuth\Internal\BlockedHostCatalog;
use Qiick\McpOAuth\Internal\KeysetPages;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\RedirectUriGuard;

/**
 * What the admin clients page reads: the clients this package
 * registered, newest first and paginated, and the blocked hosts. Public ids
 * and display hosts only; never a secret.
 *
 * @internal
 */
final class ClientAdminService
{
    public function __construct(
        private readonly GrantStoreContract $grantStore,
        private readonly RedirectUriGuard $redirectUriGuard,
    ) {}

    /**
     * Passport clients that have a metadata row: the product's own Passport
     * clients are not MCP clients and never listed or blocked here.
     *
     * @return Builder<Client>
     */
    public static function packageClients(): Builder
    {
        /** @var Builder<Client> $clients */
        $clients = Passport::client()->newQuery()->whereIn('id', OAuthClientMetadata::query()->select('client_id'));

        return $clients;
    }

    /**
     * Load the document identifier alongside each client for bounded host scans.
     *
     * @return Builder<Client>
     */
    public static function packageClientsWithMetadataDocumentUrl(): Builder
    {
        $clients = self::packageClients();

        return $clients->addSelect([
            'metadata_document_url' => OAuthClientMetadata::query()->select('metadata_document_url')
                ->whereColumn('client_id', $clients->getModel()->qualifyColumn('id')),
        ]);
    }

    /**
     * @return LengthAwarePaginator<int, array{id: string, name: string, redirectHosts: list<string>, isRevoked: bool, hasEverAuthorized: bool, createdAt: string|null}>
     */
    public function clients(): LengthAwarePaginator
    {
        // shortcut: a fixed page size; add a validated ?per_page when a page needs one.
        $clientsPerPage = 50;
        $clientPage = self::packageClients()->orderByDesc('created_at')->orderByDesc('id')->paginate($clientsPerPage);
        /** @var list<string> $clientIdsOnPage Passport client ids are UUID strings */
        $clientIdsOnPage = $clientPage->getCollection()->modelKeys();
        // The product's grants, or the approval mark that outlives their purge.
        $everAuthorizedClientIds = [
            ...$this->grantStore->everAuthorized($clientIdsOnPage),
            ...OAuthClientMetadata::query()->whereIn('client_id', $clientIdsOnPage)->whereNotNull('first_authorized_at')->pluck('client_id')->all(),
        ];

        return $clientPage->through(function (Client $client) use ($everAuthorizedClientIds): array {
            /** @var array{id: string, name: string, revoked: bool} $clientRow */
            $clientRow = $client->only(['id', 'name', 'revoked']);

            return [
                'id' => $clientRow['id'],
                'name' => $clientRow['name'],
                'redirectHosts' => $this->redirectHostsOf($client),
                'isRevoked' => $clientRow['revoked'],
                'hasEverAuthorized' => in_array($clientRow['id'], $everAuthorizedClientIds, true),
                'createdAt' => self::iso8601($client->getAttribute('created_at')),
            ];
        });
    }

    /**
     * shortcut: every block, read a page at a time; the list itself is the public return
     * shape, so a capped admin page waits for a post-1.0 contract.
     *
     * @return list<array{id: string|null, host: string, matchMode: string, reason: mixed, expiresAt: string|null, createdAt: string|null}>
     */
    public function blockedHosts(): array
    {
        /** @var list<array{id: string|null, host: string, matchMode: string, reason: mixed, expiresAt: string|null, createdAt: string|null}> $blockedHosts */
        $blockedHosts = OAuthBlockedRedirectHost::query()->lazyById(KeysetPages::current()->rowsPerPage, 'host')->map(
            static fn (OAuthBlockedRedirectHost $blockedHost): array => [
                'id' => $blockedHost->public_id,
                'host' => $blockedHost->host,
                'matchMode' => $blockedHost->match_mode,
                'reason' => $blockedHost->getAttribute('reason'),
                'expiresAt' => self::iso8601($blockedHost->getAttribute('expires_at')),
                'createdAt' => self::iso8601($blockedHost->getAttribute('created_at')),
            ],
        )->all();

        return $blockedHosts;
    }

    /** How many active clients a block of this normalised host would revoke. */
    public function countClientsBlockedBy(string $normalizedHost, bool $isSubdomainMatched): int
    {
        $guard = new RedirectUriGuard(new BlockedHostCatalog([new BlockedRedirectHostData($normalizedHost, $isSubdomainMatched)]));

        return self::packageClientsWithMetadataDocumentUrl()->useWritePdo()->where('revoked', false)->lazyById()
            ->filter(static function (Client $client) use ($guard): bool {
                /** @var string|null $metadataDocumentUrl The nullable document URL selected alongside the client */
                $metadataDocumentUrl = $client->getAttribute('metadata_document_url');

                return $guard->clientHasBlockedHost($client, $metadataDocumentUrl);
            })
            ->count();
    }

    private static function iso8601(mixed $dateTime): ?string
    {
        return $dateTime instanceof DateTimeInterface ? $dateTime->format(DATE_ATOM) : null;
    }

    /**
     * @return list<string>
     */
    private function redirectHostsOf(Client $client): array
    {
        /** @var list<string> $redirectUris Passport's accessor always returns a list */
        $redirectUris = $client->getAttribute('redirect_uris');
        $displayHosts = array_map($this->redirectUriGuard->displayHostOf(...), $redirectUris);

        return array_values(array_unique($displayHosts));
    }
}
