<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Illuminate\Contracts\Database\Query\Expression;
use Illuminate\Database\Grammar;

/** Makes Passport's configurable key columns compare as exact text on each engine.
 *
 * @internal
 */
final readonly class ExactTextColumnExpression implements Expression
{
    /** @param 'mariadb'|'mysql'|'sqlite'|'pgsql'|'other' $engine */
    public function __construct(private string $column, private string $engine) {}

    public function getValue(Grammar $grammar): string
    {
        $column = $grammar->wrap($this->column);

        return match ($this->engine) {
            'mariadb' => "cast({$column} as char character set utf8mb4) collate utf8mb4_nopad_bin",
            'mysql' => "cast({$column} as char character set utf8mb4) collate utf8mb4_0900_bin",
            'sqlite' => "cast({$column} as text) collate binary",
            'pgsql' => "cast({$column} as text) collate \"C\"",
            'other' => "cast({$column} as text)",
        };
    }
}
