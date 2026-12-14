<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Qiick\McpOAuth\Models\OAuthClientMetadata;

/** Durable Passport-to-Access witness. The same grant ID is used on every rotation. */
return new class extends Migration
{
    public function getConnection(): ?string
    {
        return $this->connection ?? config('passport.connection');
    }

    public function up(): void
    {
        Schema::create('oauth_grant_bindings', static function (Blueprint $table): void {
            $table->uuid('grant_id')->primary();
            $table->uuid('client_id');
            $userIdentifier = $table->string('user_identifier', 64)->index();
            $bindingKey = $table->string('passport_binding_key', 64)->unique();
            $table->uuid('organisation_id')->nullable();
            $table->foreignUuid('principal_id')->nullable()->index()->constrained('principals')->restrictOnDelete();
            $table->foreignUuid('ceiling_principal_id')->nullable()->unique()->constrained('principals')->restrictOnDelete();
            $table->index(['client_id', 'principal_id', 'revoked_at'], 'oauth_binding_client_principal_index');
            $table->index(['organisation_id', 'user_identifier'], 'oauth_binding_organisation_user_index');
            // Retire the witness before changing the product grant, so SQL already denies it.
            $table->dateTime('revoked_at')->nullable()->index();
            $table->dateTime('expires_at')->nullable()->index();
            $table->unsignedSmallInteger('ceiling_version')->default(1);
            $table->dateTime('created_at');
            $table->dateTime('updated_at')->nullable();
            $table->unsignedSmallInteger('schema_version')->default(1);
            $table->json('metadata')->nullable();
            $table->string('revocation_reason', 32)->nullable();

            $connection = Schema::getConnection();

            if ($connection instanceof MySqlConnection) {
                $binaryCollation = $connection->isMaria() ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin';
                $userIdentifier->collation($binaryCollation);
                $bindingKey->collation($binaryCollation);
            }
        });

        if (config('mcp-oauth.migrations.client_organisation_trigger', true)) {
            $this->installOptionalOwnershipGuard(Schema::getConnection());
        }
    }

    public function down(): void
    {
        $connection = Schema::getConnection();
        $grammar = $connection->getQueryGrammar();
        $guard = $grammar->wrapTable(OAuthClientMetadata::ORGANISATION_GUARD_TRIGGER);

        if ($connection->getDriverName() === 'pgsql') {
            $clients = $grammar->wrapTable('oauth_client_metadata');
            $connection->statement("DROP TRIGGER IF EXISTS {$guard} ON {$clients}");
            $connection->statement("DROP FUNCTION IF EXISTS {$guard}()");
        } else {
            $connection->statement("DROP TRIGGER IF EXISTS {$guard}");
        }

        Schema::dropIfExists('oauth_grant_bindings');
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
};
