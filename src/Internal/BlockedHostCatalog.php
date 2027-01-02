<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Closure;
use InvalidArgumentException;
use Qiick\McpOAuth\Data\BlockedRedirectHostData;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\RedirectUriGuard;
use Qiick\McpOAuth\Services\McpRequestMemoService;

/**
 * Supplies blocked hosts and their match mode for {@see RedirectUriGuard}.
 * A fixed list is for unit tests; production loads non-expired rows from
 * {@see OAuthBlockedRedirectHost}. Only `exact` narrows a block to the host
 * itself: any other `match_mode` value, a typo included, also blocks the
 * subdomains, so a bad row errs towards refusing.
 *
 * @internal
 */
final class BlockedHostCatalog
{
    /**
     * @param  list<string|BlockedRedirectHostData>|null  $hosts  null loads from the database; a bare string blocks the host and its subdomains
     */
    public function __construct(
        private readonly ?array $hosts = null,
    ) {}

    /**
     * @param  Closure(string): string  $normalize
     * @return list<BlockedRedirectHostData>
     */
    public function all(Closure $normalize): array
    {
        $memo = $this->hosts === null ? McpRequestMemoService::current() : null;

        if ($memo === null) {
            return $this->normalized($normalize);
        }

        return $memo->blockedHosts ??= $this->normalized($normalize);
    }

    /**
     * @param  Closure(string): string  $normalize
     * @return list<BlockedRedirectHostData>
     */
    private function normalized(Closure $normalize): array
    {
        $normalizedHosts = [];

        foreach ($this->load() as $blockedHost) {
            try {
                $normalizedHosts[] = new BlockedRedirectHostData($normalize($blockedHost->host), $blockedHost->shouldMatchSubdomains);
            } catch (InvalidArgumentException) {
                // A stored host that cannot be normalised cannot match.
            }
        }

        return $normalizedHosts;
    }

    /** @return list<BlockedRedirectHostData> */
    private function load(): array
    {
        if ($this->hosts !== null) {
            return array_map(
                static fn (string|BlockedRedirectHostData $blockedHost): BlockedRedirectHostData => is_string($blockedHost)
                    ? new BlockedRedirectHostData($blockedHost)
                    : $blockedHost,
                $this->hosts,
            );
        }

        $blockedHostRows = OAuthBlockedRedirectHost::query()->useWritePdo()
            ->where(static function ($hostQuery): void {
                $hostQuery->whereNull('expires_at')
                    ->orWhere('expires_at', '>', now('UTC'));
            })
            // shortcut: reads a page at a time but keeps every active block in memory for the
            // request; query only the candidate host and its suffixes once stored hosts are
            // guaranteed to be in normalised form.
            ->select(['id', 'host', 'match_mode'])
            ->lazyById(KeysetPages::current()->rowsPerPage);
        $blockedHosts = [];

        foreach ($blockedHostRows as $blockedHostRow) {
            $blockedHosts[] = new BlockedRedirectHostData(
                $blockedHostRow->host,
                $blockedHostRow->match_mode !== OAuthBlockedRedirectHost::MATCH_MODE_EXACT,
            );
        }

        return $blockedHosts;
    }
}
