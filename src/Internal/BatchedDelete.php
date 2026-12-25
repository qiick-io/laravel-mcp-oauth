<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Illuminate\Database\Query\Builder;
use Illuminate\Support\Collection;

/**
 * Deletes or counts the rows a query selects while walking their table by
 * primary key, a page at a time. The query, an anti-join, only ever probes the
 * ids of one page: over the whole table MariaDB materialises the other table
 * again for every page, and MySQL takes minutes. Nothing is locked but the
 * rows that go, and each delete applies the query again: a row that stopped
 * matching since its page was read stays.
 *
 * @internal
 */
final class BatchedDelete
{
    /** @return int the number of rows deleted, or that a real run would delete */
    public static function execute(Builder $rows, bool $isDryRun = false): int
    {
        $matchedCount = 0;
        $rowsPerPage = 1000;
        $table = $rows->newQuery()->from($rows->from)->useWritePdo();

        $table->select('id')->chunkById($rowsPerPage, static function (Collection $page) use ($rows, $isDryRun, &$matchedCount): void {
            $matchedIds = (clone $rows)->whereIn('id', $page->pluck('id')->all())->pluck('id')->all();

            if ($matchedIds !== []) {
                $matchedCount += $isDryRun ? count($matchedIds) : (clone $rows)->whereIn('id', $matchedIds)->delete();
            }
        });

        return $matchedCount;
    }
}
