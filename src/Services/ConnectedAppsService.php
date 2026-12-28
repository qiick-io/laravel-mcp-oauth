<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use DateTimeInterface;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Date;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Contracts\RevokedGrantHistoryContract;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\RedirectUriGuard;

/**
 * What a Connected apps page reads, the package's or a product's own: the signed-in user's active grants
 * (GrantStoreContract::activeForUser()), each with the client it was given to. A
 * grant whose client no longer exists is still listed, so the user can
 * revoke it.
 *
 * @phpstan-type ConnectedAppRow array{id: string, client: array{id: string, name: string|null, redirectHosts: list<string>}, scopes: list<string>, display: array<string, mixed>, authorizedAt: string|null, lastUsedAt: string|null}
 * @phpstan-type RevokedAppRow array{id: string, client: array{id: string, name: string|null, redirectHosts: list<string>}, scopes: list<string>, display: array<string, mixed>, authorizedAt: string|null, lastUsedAt: string|null, revokedAt: string|null, revocationReason: string|null}
 *
 * @api
 */
final class ConnectedAppsService
{
    public function __construct(
        private readonly GrantStoreContract $grantStore,
        private readonly RedirectUriGuard $redirectUriGuard,
    ) {}

    /**
     * @return list<ConnectedAppRow>
     */
    public function forUser(Authenticatable $user): array
    {
        return $this->summaries($this->grantStore->activeForUser($user));
    }

    /** @return list<RevokedAppRow>|null null when the product has not adopted history */
    public function historyForUser(Authenticatable $user): ?array
    {
        if (! $this->grantStore instanceof RevokedGrantHistoryContract) {
            return null;
        }

        $now = Date::now('UTC')->toDateTimeImmutable();
        $cutoff = $now->modify('-'.self::historyWindowDays().' days');
        $userIdentifier = PassportUserIdentifier::of($user);
        $grants = [];

        foreach ($this->grantStore->revokedForUserSince($user, $cutoff) as $grant) {
            if ($grant->userIdentifier === $userIdentifier && $grant->isRevoked
                && $grant->revokedAt !== null && $grant->revokedAt > $cutoff && $grant->revokedAt <= $now) {
                $grants[] = $grant;
            }
        }

        return array_map(static fn (array $summary, GrantRecordData $grant): array => [
            ...$summary,
            'revokedAt' => $grant->revokedAt?->format(DateTimeInterface::ATOM),
            'revocationReason' => $grant->revocationReason?->value,
        ], $this->summaries($grants), $grants);
    }

    /** @internal */
    public static function historyWindowDays(): int
    {
        return 30;
    }

    /**
     * @param  list<GrantRecordData>  $grants
     * @return list<ConnectedAppRow>
     */
    private function summaries(array $grants): array
    {
        $clientsById = Passport::client()->newQuery()
            ->whereKey(array_map(static fn (GrantRecordData $grant): string => $grant->clientId, $grants))
            ->get()
            ->keyBy('id');

        return array_map(fn (GrantRecordData $grant): array => [
            'id' => $grant->id,
            'client' => $this->clientSummary($grant->clientId, $clientsById->get($grant->clientId)),
            'scopes' => $grant->scopes,
            'display' => $grant->display,
            'authorizedAt' => $grant->authorizedAt?->format(DateTimeInterface::ATOM),
            'lastUsedAt' => $grant->lastUsedAt?->format(DateTimeInterface::ATOM),
        ], $grants);
    }

    /**
     * The user's own active grant with this id, or null.
     */
    public function activeGrantOf(Authenticatable $user, string $grantId): ?GrantRecordData
    {
        foreach ($this->grantStore->activeForUser($user) as $grant) {
            if ($grant->id === $grantId) {
                return $grant;
            }
        }

        return null;
    }

    /**
     * The given grants whose revocation is claimed but not recorded yet. Their
     * credentials are already disabled, and `mcp-oauth:complete-revocations`
     * finishes what a request left. Pass only grants the reader may see.
     *
     * @param  list<string>  $grantIds
     * @return list<string>
     */
    public function pendingRevocationsOf(array $grantIds): array
    {
        /** @var list<string> $pendingGrantIds */
        $pendingGrantIds = PendingRevocationsService::query()->whereIn('grant_id', $grantIds)->pluck('grant_id')->all();

        return $pendingGrantIds;
    }

    /**
     * List the grants with unfinished revocations so product pages can show their pending state.
     * Pass only grant IDs the viewer is authorized to see. An expired claim still counts until
     * the revocation is completed.
     *
     * @param  list<string>  $grantIds
     * @return list<string>
     */
    public function pendingRevocationGrantIds(array $grantIds): array
    {
        return $this->pendingRevocationsOf($grantIds);
    }

    /**
     * @return array{id: string, name: string|null, redirectHosts: list<string>}
     */
    private function clientSummary(string $clientId, ?Client $client): array
    {
        /** @var list<string> $redirectUris Passport's accessor always returns a list */
        $redirectUris = $client?->getAttribute('redirect_uris') ?? [];
        /** @var string|null $name */
        $name = $client?->getAttribute('name');

        return [
            'id' => $clientId,
            'name' => $name,
            'redirectHosts' => array_values(array_unique(array_map($this->redirectUriGuard->displayHostOf(...), $redirectUris))),
        ];
    }
}
