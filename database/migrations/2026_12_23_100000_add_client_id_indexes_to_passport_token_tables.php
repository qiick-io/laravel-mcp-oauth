<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Laravel\Passport\Passport;

/**
 * Blocking, deleting or purging a client finds its tokens and codes by
 * `client_id`, which Passport does not index. An index changes no column of
 * Passport's tables. A table that is missing (Passport's migrations are dated
 * when they are published, so a new install creates it later) or already
 * indexed is left alone; `mcp-oauth:check` reports an index still missing.
 */
return new class extends Migration
{
    public function getConnection(): ?string
    {
        return $this->connection ?? config('passport.connection');
    }

    public function up(): void
    {
        foreach ($this->indexNames() as $tableName => $indexName) {
            if (! Schema::hasTable($tableName) || array_any(Schema::getIndexes($tableName), static fn (array $index): bool => ($index['columns'][0] ?? null) === 'client_id')) {
                continue;
            }

            Schema::table($tableName, static function (Blueprint $table) use ($indexName): void {
                $table->index('client_id', $indexName);
            });
        }
    }

    public function down(): void
    {
        foreach ($this->indexNames() as $tableName => $indexName) {
            // By name: an index the host made itself stays.
            if (Schema::hasTable($tableName) && Schema::hasIndex($tableName, $indexName)) {
                Schema::table($tableName, static function (Blueprint $table) use ($indexName): void {
                    $table->dropIndex($indexName);
                });
            }
        }
    }

    /** @return array<string, string> table => index */
    private function indexNames(): array
    {
        return [
            Passport::token()->getTable() => 'mcp_oauth_access_tokens_client_index',
            Passport::authCode()->getTable() => 'mcp_oauth_auth_codes_client_index',
        ];
    }
};
