<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Closure;
use Illuminate\Cache\Lock;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\UniqueConstraintViolationException;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Internal\BoundedPositiveInt;

/** @internal */
final readonly class RegistrationCapacityService
{
    public function __construct(private CacheRepository $cache, private ConfigRepository $config) {}

    public function hasReachedLimit(): bool
    {
        $limit = BoundedPositiveInt::require(
            $this->config->get('mcp-oauth.registrations_global_cap'),
            'registrations_global_cap',
            BoundedPositiveInt::REGISTRATIONS_GLOBAL_CAP_MAX,
        );

        return Passport::client()->newQuery()->useWritePdo()->where('revoked', false)->count() >= $limit;
    }

    /**
     * Holds the same lock through DCR and CIMD registration commit.
     *
     * @template TResult
     *
     * @param  Closure(): TResult  $register
     * @return TResult
     *
     * @throws LockTimeoutException
     * @throws UniqueConstraintViolationException if the registration callback collides
     */
    public function duringRegistration(Closure $register): mixed
    {
        $store = $this->cache->getStore();

        if (! $store instanceof LockProvider) {
            throw new LockTimeoutException;
        }

        // Keep the timing values executable so PCOV can attribute their mutations.
        $leaseSeconds = 30;
        $waitSeconds = 5;
        $retryMilliseconds = 20;
        $lock = $store->lock('mcp-oauth:v1:registration-capacity', $leaseSeconds);

        if ($lock instanceof Lock) {
            // Queued registrations can acquire the lock as soon as the short
            // database transaction commits, without waiting a quarter second each.
            $lock->betweenBlockedAttemptsSleepFor($retryMilliseconds);
        }

        /** @var TResult $result */
        $result = $lock->block($waitSeconds, $register);

        return $result;
    }
}
