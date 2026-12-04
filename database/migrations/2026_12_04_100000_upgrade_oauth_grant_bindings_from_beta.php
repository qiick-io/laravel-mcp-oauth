<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Qiick\McpOAuth\Models\OAuthClientMetadata;

/** Upgrades persistent beta witnesses so retiring one can release its Access principals. */
return new class extends Migration
{
    public function getConnection(): ?string
    {
        return $this->connection ?? config('passport.connection');
    }

    public function up(): void
    {
        $connection = Schema::getConnection();
        $schema = $connection->getSchemaBuilder();
        $principalColumns = array_column($schema->getColumns('oauth_grant_bindings'), 'nullable', 'name');
        $requiredReferences = array_keys(array_intersect_key($principalColumns, array_flip(['principal_id', 'ceiling_principal_id'])), false, true);

        if ($requiredReferences !== []) {
            $makeReferencesNullable = static function () use ($schema, $requiredReferences): void {
                $schema->table('oauth_grant_bindings', static function (Blueprint $table) use ($requiredReferences): void {
                    foreach ($requiredReferences as $column) {
                        $table->uuid($column)->nullable()->change();
                    }
                });
            };

            if ($connection->getDriverName() === 'sqlite') {
                // Laravel rebuilds the table on SQLite. Disable foreign keys
                // before BEGIN so the drop cannot cascade to a product table.
                $rebuild = fn () => $connection->transaction($makeReferencesNullable);

                if ($connection->scalar('PRAGMA foreign_keys', [], false)) {
                    if ($connection->transactionLevel() > 0) {
                        throw new LogicException('Run the OAuth beta schema migration outside a SQLite transaction so foreign keys can be suspended during the table rebuild.');
                    }

                    $schema->withoutForeignKeyConstraints($rebuild);
                } else {
                    $rebuild();
                }
            } else {
                $makeReferencesNullable();
            }
        }

        if (config('mcp-oauth.migrations.client_organisation_trigger', true)) {
            $this->installOptionalOwnershipGuard($connection);
        }
    }

    private function installOptionalOwnershipGuard(Connection $connection): void
    {
        try {
            if ($connection->getDriverName() === 'pgsql') {
                // A failed DDL statement aborts the current PostgreSQL transaction level.
                $connection->transaction(fn () => $this->guardOwnershipChanges($connection));
            } else {
                $this->guardOwnershipChanges($connection);
            }
        } catch (QueryException $exception) {
            // MySQL/MariaDB privilege denial, including binary logging's SUPER requirement.
            $driverError = (int) ($exception->errorInfo[1] ?? 0);

            if (! in_array($driverError, [1142, 1227, 1419], true) && $exception->getCode() !== '42501') {
                throw $exception;
            }

            Log::warning('MCP OAuth skipped the optional client organisation trigger because the migration user lacks permission. Ownership transfers still require ReassignClientOrganisationAction. Run mcp-oauth:check to inspect the trigger.');
        }
    }

    private function guardOwnershipChanges(Connection $connection): void
    {
        $grammar = $connection->getQueryGrammar();
        $clients = $grammar->wrapTable('oauth_client_metadata');
        $bindings = $grammar->wrapTable('oauth_grant_bindings');
        $guard = $grammar->wrapTable(OAuthClientMetadata::ORGANISATION_GUARD_TRIGGER);
        $hasLiveBinding = "EXISTS (SELECT 1 FROM {$bindings} WHERE client_id = OLD.client_id AND revoked_at IS NULL)";
        $message = 'Retire OAuth credentials before changing the client organisation.';

        // An update outside the product action must never hide an active binding
        // until an ownership round trip happens to make the same grant eligible again.
        if ($connection->getDriverName() === 'pgsql') {
            $connection->statement(<<<SQL
                CREATE OR REPLACE FUNCTION {$guard}() RETURNS trigger LANGUAGE plpgsql AS \$\$
                BEGIN
                    IF {$hasLiveBinding} THEN
                        RAISE EXCEPTION '{$message}';
                    END IF;
                    RETURN NEW;
                END;
                \$\$
                SQL);
            $connection->statement(<<<SQL
                CREATE OR REPLACE TRIGGER {$guard} BEFORE UPDATE OF organisation_id ON {$clients} FOR EACH ROW
                WHEN (NEW.organisation_id IS DISTINCT FROM OLD.organisation_id) EXECUTE FUNCTION {$guard}()
                SQL);

            return;
        }

        $connection->statement(match ($connection->getDriverName()) {
            'sqlite' => <<<SQL
                CREATE TRIGGER IF NOT EXISTS {$guard} BEFORE UPDATE OF organisation_id ON {$clients} FOR EACH ROW
                WHEN NEW.organisation_id IS NOT OLD.organisation_id AND {$hasLiveBinding}
                BEGIN SELECT RAISE(ABORT, '{$message}'); END
                SQL,
            'mysql', 'mariadb' => <<<SQL
                CREATE TRIGGER IF NOT EXISTS {$guard} BEFORE UPDATE ON {$clients} FOR EACH ROW
                BEGIN
                    IF NOT (NEW.organisation_id <=> OLD.organisation_id) AND {$hasLiveBinding} THEN
                        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = '{$message}';
                    END IF;
                END
                SQL,
            default => throw new LogicException('Unsupported OAuth client organisation database driver.'),
        });
    }

    public function down(): void
    {
        // Retired rows may now have null references. Keep the compatible
        // schema and guard on rollback; the create migration owns cleanup.
    }
};
