<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Illuminate\Contracts\Database\Query\Expression;
use Illuminate\Database\Grammar;
use Illuminate\Database\Query\Grammars\PostgresGrammar;
use Illuminate\Database\Query\Grammars\SQLiteGrammar;
use Laravel\Passport\Passport;

/**
 * `access_token_id` of Passport's refresh tokens, compared byte for byte.
 * SQLite and PostgreSQL keep a column's declared collation through a
 * comparison, so a NOCASE or nondeterministic ICU column would match
 * another token's id; MySQL and MariaDB compare these ids as declared.
 *
 * @internal
 */
final readonly class ExactAccessTokenIdExpression implements Expression
{
    public function getValue(Grammar $grammar): string
    {
        $column = $grammar->wrap(Passport::refreshToken()->qualifyColumn('access_token_id'));

        if ($grammar instanceof SQLiteGrammar) {
            return "{$column} collate binary";
        }

        if ($grammar instanceof PostgresGrammar) {
            return "{$column} collate \"C\"";
        }

        return $column;
    }
}
