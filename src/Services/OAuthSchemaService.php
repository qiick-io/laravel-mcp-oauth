<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Builder;
use Illuminate\Support\Facades\Schema;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Internal\GrantBindingColumn;
use Qiick\McpOAuth\Models\OAuthClientMetadata;

/**
 * Probes the package's live schema before a deploy can serve OAuth traffic.
 *
 * @phpstan-type SchemaContract array{
 *     tables: array<string, array{required: array<string, string>, nullable: array<string, string>, primary: list<string>, unique: list<list<string>>, indexes: list<list<string>>}>,
 *     binding_types: list<string>,
 *     access_tables: array<string, array<string, string>>,
 *     type_aliases: array<string, array<string, list<string>>>,
 *     type_normalization: array<string, string>
 * }
 *
 * @internal
 */
final class OAuthSchemaService
{
    /** @return list<string> Schema mismatches; an off and wholly unmigrated installation is allowed. */
    public function problems(bool $isEnabled, ?string $triggerProblem): array
    {
        /** @var SchemaContract $contract */
        $contract = require __DIR__.'/../../database/schema/mcp-oauth.php';
        $expectedTables = $contract['tables'];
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
                $columns = array_column($schema->getColumns($table), null, 'name');

                if ($columns === []) {
                    $missingTables[] = "Table [{$table}] is missing or not visible.";

                    continue;
                }

                $driver = self::driverName($schema);
                $typeAliases = $contract['type_aliases'][$driver] ?? [];

                foreach ([...$expected['required'], ...$expected['nullable']] as $column => $expectedType) {
                    if (! isset($columns[$column])) {
                        $problems[] = "Column [{$table}.{$column}] is missing.";

                        continue;
                    }

                    $isNullable = isset($expected['nullable'][$column]);
                    $installed = $columns[$column];

                    if ($installed['nullable'] !== $isNullable) {
                        $nullability = $isNullable ? 'allow NULL' : 'be NOT NULL';
                        $problems[] = "Column [{$table}.{$column}] must {$nullability}.";
                    }

                    $installedType = self::normaliseType($installed['type'], $contract['type_normalization']);

                    if (! self::columnTypeMatches($expectedType, $installedType, $driver, $typeAliases)) {
                        $problems[] = "Column [{$table}.{$column}] must have type [{$expectedType}], found [{$installedType}].";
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

        $problems = [...$problems, ...$this->hostSchemaProblems($defaultSchema, $passportSchema, $contract)];

        if ($triggerProblem !== null) {
            $problems[] = $triggerProblem;
        }

        return [...$missingTables, ...$problems];
    }

    private static function driverName(Builder $schema): string
    {
        $connection = $schema->getConnection();

        return $connection instanceof MySqlConnection && $connection->isMaria() ? 'mariadb' : $connection->getDriverName();
    }

    /** @param  array<string, string>  $normalization */
    private static function normaliseType(string $type, array $normalization): string
    {
        return preg_replace(array_keys($normalization), array_values($normalization), $type) ?? $type;
    }

    /** @param  array<string, list<string>>  $aliases */
    private static function columnTypeMatches(string $expected, string $installed, string $driver, array $aliases): bool
    {
        return $installed === $expected
            || in_array($installed, $aliases[$expected] ?? [], true)
            // SQLite's string grammar omits the width. Check any declared width.
            || ($driver === 'sqlite' && $installed === 'varchar' && str_starts_with($expected, 'varchar('));
    }

    /** @param  array<string, list<string>>  $aliases */
    private static function compatibleHostType(string $expected, string $installed, string $driver, array $aliases): bool
    {
        if (self::columnTypeMatches($expected, $installed, $driver, $aliases)) {
            return true;
        }

        $varchar = '/\Avarchar\((\d+)\)\z/';

        return preg_match($varchar, $expected, $minimumWidth) === 1
            && preg_match($varchar, $installed, $installedWidth) === 1
            && (int) $installedWidth[1] >= (int) $minimumWidth[1];
    }

    /**
     * @param  SchemaContract  $contract
     * @return list<string>
     */
    private function hostSchemaProblems(Builder $defaultSchema, Builder $passportSchema, array $contract): array
    {
        $connection = $defaultSchema->getConnection();

        foreach ([$passportSchema->getConnection(), Passport::client()->getConnection(), Passport::token()->getConnection(),
            Passport::refreshToken()->getConnection(), Passport::authCode()->getConnection()] as $passportConnection) {
            if ($passportConnection !== $connection) {
                return ['Passport, MCP OAuth and Laravel Access must use the default database connection.'];
            }
        }

        $problems = [];
        $driver = self::driverName($defaultSchema);
        $aliases = $contract['type_aliases'][$driver] ?? [];
        $normalization = $contract['type_normalization'];
        $tokenTable = Passport::token()->getTable();
        $bindingColumn = GrantBindingColumn::from(config());

        try {
            $tokenTypes = array_column($passportSchema->getColumns($tokenTable), 'type', 'name');

            if (! isset($tokenTypes[$bindingColumn])) {
                $problems[] = "Passport token binding column [{$tokenTable}.{$bindingColumn}] is missing. Set mcp-oauth.grant_binding_column to the installed column or add the configured column.";
            } else {
                $installed = self::normaliseType($tokenTypes[$bindingColumn], $normalization);

                if (! array_any($contract['binding_types'], static fn (string $expected): bool => self::compatibleHostType($expected, $installed, $driver, $aliases))) {
                    $problems[] = "Passport token binding column [{$tokenTable}.{$bindingColumn}] must store a UUID or bigint, found [{$installed}].";
                }
            }

            // Token issuance writes it and /mcp filters on it: without it every code exchange answers 503.
            if (! isset($tokenTypes['audience'])) {
                $problems[] = "Passport token audience column [{$tokenTable}.audience] is missing. Add it with the host-owned binding migration.";
            }
        } catch (QueryException $exception) {
            $problems[] = "Unable to inspect Passport token table [{$tokenTable}] (SQLSTATE {$exception->getCode()}).";
        }

        // The package migration skips a Passport table that did not exist when it ran.
        foreach ([$tokenTable, Passport::authCode()->getTable()] as $clientTable) {
            try {
                if (! array_any($passportSchema->getIndexes($clientTable), static fn (array $index): bool => ($index['columns'][0] ?? null) === 'client_id')) {
                    $problems[] = "Missing index on [{$clientTable}.client_id]. Add \$table->index('client_id') in a migration that runs after Passport's.";
                }
            } catch (QueryException $exception) {
                $problems[] = "Unable to inspect Passport table [{$clientTable}] (SQLSTATE {$exception->getCode()}).";
            }
        }

        $guard = config('passport.guard') ?: config('auth.defaults.guard');
        $provider = is_string($guard) ? config("auth.guards.{$guard}.provider") : null;
        $modelClass = is_string($provider) ? config("auth.providers.{$provider}.model") : null;

        if (is_string($modelClass) && is_subclass_of($modelClass, Model::class)) {
            $userModel = new $modelClass;

            if (! in_array($userModel->getKeyType(), ['int', 'integer'], true)) {
                $problems[] = 'The Passport session user model must use integer user identifiers.';
            }
        }

        foreach ($contract['access_tables'] as $table => $columns) {
            try {
                $accessTypes = array_column($defaultSchema->getColumns($table), 'type', 'name');

                foreach ($columns as $column => $expected) {
                    if (! isset($accessTypes[$column])) {
                        $problems[] = "Laravel Access column [{$table}.{$column}] is missing.";

                        continue;
                    }

                    $installed = self::normaliseType($accessTypes[$column], $normalization);

                    if (! self::compatibleHostType($expected, $installed, $driver, $aliases)) {
                        $width = str_starts_with($expected, 'varchar(') ? ' or a wider string' : '';
                        $problems[] = "Laravel Access column [{$table}.{$column}] must have type [{$expected}]{$width}, found [{$installed}].";
                    }
                }
            } catch (QueryException $exception) {
                $problems[] = "Unable to inspect Laravel Access table [{$table}] (SQLSTATE {$exception->getCode()}).";
            }
        }

        return $problems;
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
