<?php

declare(strict_types=1);

use Illuminate\Database\Query\Grammars\MariaDbGrammar;
use Illuminate\Database\Query\Grammars\MySqlGrammar;
use Illuminate\Database\Query\Grammars\PostgresGrammar;
use Illuminate\Database\Query\Grammars\SQLiteGrammar;
use Illuminate\Support\Facades\DB;
use Qiick\McpOAuth\Internal\ExactAccessTokenIdExpression;

it('compares the qualified access token id byte for byte where the engine keeps a column collation', function (string $grammarClass, string $expected): void {
    expect((new ExactAccessTokenIdExpression)->getValue(new $grammarClass(DB::connection())))->toBe($expected);
})->with([
    'SQLite' => [SQLiteGrammar::class, '"oauth_refresh_tokens"."access_token_id" collate binary'],
    'PostgreSQL' => [PostgresGrammar::class, '"oauth_refresh_tokens"."access_token_id" collate "C"'],
    'MySQL' => [MySqlGrammar::class, '`oauth_refresh_tokens`.`access_token_id`'],
    'MariaDB' => [MariaDbGrammar::class, '`oauth_refresh_tokens`.`access_token_id`'],
]);
