<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Closure;
use Illuminate\Database\Query\Builder;

/**
 * Bounds the statements that touch a set growing with user data. Revocation,
 * erasure and export read their id set once, for one snapshot, and write or
 * read it a page of ids at a time (chunks()). Other reads page by one indexed
 * key as they go (each(): `where key > last order by key limit n`).
 *
 * Resolved from the container: tests bind a smaller page to cross page
 * boundaries with a few rows.
 *
 * @internal
 */
final readonly class KeysetPages
{
    private const string CURSOR = 'mcp_oauth_keyset_key';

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
     * Splits a fixed set of ids, read once, into pages for the writes or reads
     * that follow, so no statement binds more than a page of them.
     *
     * @param  array<array-key, mixed>  $ids
     * @return list<list<mixed>>
     */
    public function chunks(array $ids): array
    {
        return array_chunk($ids, $this->rowsPerPage);
    }

    /**
     * Calls $each with the keys of one page at a time, read as the pages go. The
     * cursor column is qualified and aliased, and every other order is dropped:
     * a model scope's own sort would otherwise lead the ORDER BY and make the
     * `key > last` cursor skip rows. The query's filters all stay.
     *
     * @param  Closure(list<mixed>): void  $each
     */
    public function each(Builder $rows, string $key, Closure $each): void
    {
        /** @var string $table every caller pages a plain table, never an alias or a subquery */
        $table = $rows->from;
        $column = "{$table}.{$key}";
        $last = null;

        do {
            $page = (clone $rows)->reorder()->select("{$column} as ".self::CURSOR)->orderBy($column)->limit($this->rowsPerPage);

            if ($last !== null) {
                $page->where($column, '>', $last);
            }

            /** @var list<mixed> $keys */
            $keys = $page->pluck(self::CURSOR)->all();

            if ($keys !== []) {
                $each($keys);
                $last = $keys[array_key_last($keys)];
            }
        } while (count($keys) === $this->rowsPerPage);
    }
}
