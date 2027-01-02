<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Closure;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Collection;
use Illuminate\Support\LazyCollection;

/**
 * Reads the keys a query selects in ascending pages of one indexed key
 * (`where key > last order by key limit n`), so no statement loads a set that
 * grows with user data (a person's tokens, a client's tokens, a grant's family).
 * A row written or deleted behind the cursor never shifts a later page.
 *
 * Resolved from the container: tests bind a smaller page to cross page
 * boundaries with a few rows.
 *
 * @internal
 */
final readonly class KeysetPages
{
    /** @var positive-int */
    public int $rowsPerPage;

    /**
     * The default is computed, not a constant: pcov never covers a constant,
     * so mutation testing could not reach it.
     *
     * @param  positive-int|null  $rowsPerPage
     */
    public function __construct(?int $rowsPerPage = null)
    {
        $this->rowsPerPage = $rowsPerPage ?? 1000;
    }

    public static function current(): self
    {
        return app(self::class);
    }

    /**
     * The keys, one page per statement, read as the caller iterates.
     *
     * @return LazyCollection<int, mixed>
     */
    public function keys(Builder $rows, string $key): LazyCollection
    {
        return (clone $rows)->select($key)->lazyById($this->rowsPerPage, $key)->map(static fn (object $row): mixed => $row->{$key});
    }

    /**
     * Calls $each with the keys of one page at a time.
     *
     * @param  Closure(list<mixed>): void  $each
     */
    public function each(Builder $rows, string $key, Closure $each): void
    {
        (clone $rows)->select($key)->chunkById($this->rowsPerPage, static function (Collection $page) use ($key, $each): void {
            /** @var list<mixed> $keys a chunk is a list, and so is its pluck */
            $keys = $page->pluck($key)->all();
            $each($keys);
        }, $key);
    }
}
