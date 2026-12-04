<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Builder;
use Illuminate\Support\Facades\Schema;
use Qiick\McpOAuth\Models\OAuthClientMetadata;

/**
 * Probes the package's live schema before a deploy can serve OAuth traffic.
 *
 * @internal
 */
final class OAuthSchemaService
{
    /** @return list<string> Schema mismatches; an off and wholly unmigrated installation is allowed. */
    public function problems(bool $isEnabled, ?string $triggerProblem): array
    {
        /** @var array<string, array{required: list<string>, nullable: list<string>, primary: list<string>, unique: list<list<string>>, indexes: list<list<string>>}> $expectedTables */
        $expectedTables = require __DIR__.'/../../database/schema/mcp-oauth.php';
        $passportSchema = (new OAuthClientMetadata)->getConnection()->getSchemaBuilder();
        $defaultSchema = Schema::connection(null);
        $missingTables = [];
        $problems = [];

        foreach ($expectedTables as $table => $expected) {
            $schema = match ($table) {
                'oauth_blocked_redirect_hosts', 'oauth_consent_records' => $defaultSchema,
                default => $passportSchema,
            };

            try {
                // Column and index introspection reads from the primary.
                $columns = array_column($schema->getColumns($table), 'nullable', 'name');

                if ($columns === []) {
                    $missingTables[] = "Table [{$table}] is missing or not visible.";

                    continue;
                }

                foreach ([...array_fill_keys($expected['required'], false), ...array_fill_keys($expected['nullable'], true)] as $column => $isNullable) {
                    if (! array_key_exists($column, $columns)) {
                        $problems[] = "Column [{$table}.{$column}] is missing.";
                    } elseif ($columns[$column] !== $isNullable) {
                        $nullability = $isNullable ? 'allow NULL' : 'be NOT NULL';
                        $problems[] = "Column [{$table}.{$column}] must {$nullability}.";
                    }
                }

                $indexes = $schema->getIndexes($table);
                $expectedIndexes = ['primary' => [$expected['primary']], 'unique' => $expected['unique'], 'index' => $expected['indexes']];

                foreach ($expectedIndexes as $type => $columnSets) {
                    foreach ($columnSets as $indexColumns) {
                        $this->checkIndex($indexes, $table, $type, $indexColumns, $problems);
                    }
                }

                if ($table === 'oauth_grant_bindings') {
                    $this->checkPrincipalForeignKeys($schema, $table, $problems);
                }
            } catch (QueryException $exception) {
                $problems[] = "Unable to inspect [{$table}] (SQLSTATE {$exception->getCode()}).";
            }
        }

        if (! $isEnabled && count($missingTables) === count($expectedTables)) {
            return [];
        }

        if ($triggerProblem !== null) {
            $problems[] = $triggerProblem;
        }

        return [...$missingTables, ...$problems];
    }

    /**
     * @param  list<array{columns: list<string>, unique: bool, primary: bool}>  $indexes
     * @param  list<string>  $columns
     * @param  list<string>  $problems
     */
    private function checkIndex(array $indexes, string $table, string $type, array $columns, array &$problems): void
    {
        foreach ($indexes as $index) {
            if ($index['columns'] === $columns && ($type === 'index' || $index[$type])) {
                return;
            }
        }

        $columnNames = implode(', ', $columns);
        $indexLabel = $type === 'index' ? 'index' : $type.' index';
        $problems[] = "Missing {$indexLabel} on [{$table}.{$columnNames}].";
    }

    /** @param list<string> $problems */
    private function checkPrincipalForeignKeys(Builder $schema, string $table, array &$problems): void
    {
        $principals = $schema->getConnection()->getTablePrefix().'principals';
        $referencedColumns = [];

        /**
         * Laravel 12 declares only array even though its drivers return structured foreign keys.
         *
         * @var list<array{columns: list<string>, foreign_table: string, foreign_columns: list<string>, on_delete: string|null}> $foreignKeys
         */
        $foreignKeys = $schema->getForeignKeys($table);

        foreach ($foreignKeys as $foreignKey) {
            $referencedColumns[] = [$foreignKey['columns'], $foreignKey['foreign_table'], $foreignKey['foreign_columns'], $foreignKey['on_delete']];
        }

        foreach (['principal_id', 'ceiling_principal_id'] as $column) {
            if (! in_array([[$column], $principals, ['id'], 'restrict'], $referencedColumns, true)) {
                $problems[] = "Missing restricted principal foreign key on [{$table}.{$column}].";
            }
        }
    }
}
