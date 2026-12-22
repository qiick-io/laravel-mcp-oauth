<?php

declare(strict_types=1);

use Illuminate\Contracts\Cache\Lock;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Contracts\Cache\Store;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Qiick\McpOAuth\Services\RegistrationCapacityService;

it('requires a cache store that can serialize registrations', function (): void {
    $cache = Mockery::mock(Repository::class);
    $cache->shouldReceive('getStore')->once()->andReturn(Mockery::mock(Store::class));
    $capacity = new RegistrationCapacityService($cache, app(ConfigRepository::class));

    expect(fn () => $capacity->duringRegistration(static fn (): string => 'registered'))
        ->toThrow(LockTimeoutException::class);
});

it('supports cache locks that implement the contract directly', function (): void {
    $register = static fn (): string => 'registered';
    $lock = Mockery::mock(Lock::class);
    $lock->shouldReceive('block')->once()->with(5, $register)->andReturnUsing(
        static fn (int $seconds, Closure $callback): string => $callback(),
    );
    $store = Mockery::mock(Store::class, LockProvider::class);
    $store->shouldReceive('lock')->once()->with('mcp-oauth:v1:registration-capacity', 30)->andReturn($lock);
    $cache = Mockery::mock(Repository::class);
    $cache->shouldReceive('getStore')->once()->andReturn($store);
    $capacity = new RegistrationCapacityService($cache, app(ConfigRepository::class));

    expect($capacity->duringRegistration($register))->toBe('registered');
});
