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
 * @internal
 */
final class KeysetPages
{
    public const int ROWS_PER_PAGE = 1000;

    /**
     * Tests lower it to cross page boundaries with a few rows; nothing else sets it.
     *
     * @var positive-int
     */
    public static int $rowsPerPage = self::ROWS_PER_PAGE;

    /**
     * The keys, one page per statement, read as the caller iterates.
     *
     * @return LazyCollection<int, mixed>
     */
    public static function keys(Builder $rows, string $key): LazyCollection
    {
        return (clone $rows)->select($key)->lazyById(self::$rowsPerPage, $key)->map(static fn (object $row): mixed => $row->{$key});
    }

    /**
     * Calls $each with the keys of one page at a time.
     *
     * @param  Closure(list<mixed>): void  $each
     */
    public static function each(Builder $rows, string $key, Closure $each): void
    {
        (clone $rows)->select($key)->chunkById(self::$rowsPerPage, static function (Collection $page) use ($key, $each): void {
            $each(array_values($page->pluck($key)->all()));
        }, $key);
    }
}
