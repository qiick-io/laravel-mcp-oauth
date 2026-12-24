<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Illuminate\Database\Query\Builder;
use Illuminate\Support\Collection;

/**
 * Deletes the rows a query selects a page at a time, so a large backlog never
 * becomes one statement that locks a whole Passport table. The pages are read
 * without a lock and each delete applies the query again: a row that stopped
 * matching since its page was read stays.
 *
 * @internal
 */
final class BatchedDelete
{
    /**
     * @param  string  $pageColumn  an indexed column to page by. Refresh tokens are
     *                              paged by access token id, so a join on it reads both tables in index order.
     */
    public static function execute(Builder $rows, string $pageColumn = 'id'): int
    {
        $deletedCount = 0;
        $rowsPerBatch = 1000;

        (clone $rows)->select($pageColumn)->chunkById($rowsPerBatch, static function (Collection $page) use ($rows, $pageColumn, &$deletedCount): void {
            $deletedCount += (clone $rows)->whereIn($pageColumn, $page->pluck($pageColumn)->all())->delete();
        }, $pageColumn);

        return $deletedCount;
    }
}
