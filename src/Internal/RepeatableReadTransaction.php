<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Closure;
use Illuminate\Database\Connection;

/**
 * Runs reads that span several statements in one snapshot: under READ
 * COMMITTED a later page could see a change that an earlier page did not.
 * Only a transaction this opens is raised to REPEATABLE READ; inside a
 * caller's transaction the reads inherit that transaction's snapshot and
 * isolation. MySQL and MariaDB take the level before the transaction starts,
 * PostgreSQL as its first statement. SQLite transactions are serializable
 * already.
 *
 * @internal
 */
final class RepeatableReadTransaction
{
    private const string STATEMENT = 'SET TRANSACTION ISOLATION LEVEL REPEATABLE READ';

    /**
     * @template TResult
     *
     * @param  Closure(): TResult  $reads
     * @return TResult
     */
    public static function run(Connection $connection, Closure $reads): mixed
    {
        if ($connection->transactionLevel() === 0 && in_array($connection->getDriverName(), ['mysql', 'mariadb'], true)) {
            $connection->statement(self::STATEMENT);
        }

        return $connection->transaction(static function () use ($connection, $reads): mixed {
            if ($connection->transactionLevel() === 1 && $connection->getDriverName() === 'pgsql') {
                $connection->statement(self::STATEMENT);
            }

            return $reads();
        });
    }
}
