<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Database\MariaDbConnection;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\PostgresConnection;
use Illuminate\Database\SQLiteConnection;
use Qiick\McpOAuth\Internal\RepeatableReadTransaction;

/*
 * Each engine's connection over an in-memory SQLite PDO, in pretend mode: the
 * statements are recorded, not run, so the test sees what each engine is sent.
 */

/** @return list<string> the statements a run sends, in order */
function repeatableReadStatements(Connection $connection, bool $isInCallerTransaction): array
{
    $run = static fn (): string => RepeatableReadTransaction::run($connection, static function () use ($connection): string {
        $connection->select('select 1');

        return 'read';
    });
    $statements = $connection->pretend(static function () use ($connection, $run, $isInCallerTransaction): void {
        expect($isInCallerTransaction ? $connection->transaction($run) : $run())->toBe('read');
    });

    return array_column($statements, 'query');
}

it('raises a transaction it opens to repeatable read, in the way each engine takes it', function (string $connectionClass, string $driver, bool $isInCallerTransaction, array $expected): void {
    /** @var class-string<Connection> $connectionClass */
    $connection = new $connectionClass(new PDO('sqlite::memory:'), '', '', ['driver' => $driver]);

    expect(repeatableReadStatements($connection, $isInCallerTransaction))->toBe($expected);
})->with([
    'MySQL' => [MySqlConnection::class, 'mysql', false, ['SET TRANSACTION ISOLATION LEVEL REPEATABLE READ', 'select 1']],
    'MariaDB' => [MariaDbConnection::class, 'mariadb', false, ['SET TRANSACTION ISOLATION LEVEL REPEATABLE READ', 'select 1']],
    'PostgreSQL' => [PostgresConnection::class, 'pgsql', false, ['SET TRANSACTION ISOLATION LEVEL REPEATABLE READ', 'select 1']],
    'SQLite' => [SQLiteConnection::class, 'sqlite', false, ['select 1']],
    'MySQL in a caller transaction' => [MySqlConnection::class, 'mysql', true, ['select 1']],
    'PostgreSQL in a caller transaction' => [PostgresConnection::class, 'pgsql', true, ['select 1']],
]);
