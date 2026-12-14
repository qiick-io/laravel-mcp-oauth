<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Append-only consent evidence. Written on approve and deny; purged
 * with the 90-day retention rule. No updated_at: retention and erasure
 * are the only operations allowed to modify existing evidence.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('oauth_consent_records', function (Blueprint $table): void {
            $table->uuid('id')->primary();
            $table->uuid('client_id')->index();
            $userIdentifier = $table->string('user_identifier', 64)->nullable()->index();
            $table->uuid('grant_id')->nullable()->index();
            // Snapshots survive the deletion of the grant or Access principal.
            $table->uuid('organisation_id')->nullable();
            $table->uuid('principal_id')->nullable()->index();
            $table->index(['organisation_id', 'user_identifier'], 'oauth_consent_organisation_user_index');
            $table->string('decision', 16);
            $table->text('redirect_uri')->nullable();
            $table->string('redirect_host')->nullable();
            // The client name and CIMD document host the page showed: a later
            // refetch can rename the client, the evidence keeps what was approved.
            $table->string('client_name')->nullable();
            $table->string('metadata_document_host')->nullable();
            $table->string('resource', 512)->nullable();
            $table->json('resource_scopes')->nullable();
            $table->json('requested_scopes');
            $table->json('granted_scopes')->nullable();
            $table->string('role')->nullable();
            $table->json('resources')->nullable();
            $table->boolean('all_resources')->default(false);
            $table->json('attributes')->nullable();
            $table->string('consent_version', 32)->nullable();
            $table->string('locale', 16)->nullable();
            $table->string('ip_address', 45)->nullable();
            $table->string('user_agent', 512)->nullable();
            // The fleet request id (http-basics `request_id` context, at most 128
            // characters) of the consent request; a longer value is not stored.
            $correlationId = $table->string('correlation_id', 128)->nullable();
            $table->dateTime('retention_until')->nullable()->index();
            $table->json('metadata')->nullable();
            $table->unsignedSmallInteger('schema_version')->default(1);
            // No database default: the model writes it in UTC. A PostgreSQL
            // CURRENT_TIMESTAMP default is the session's local time.
            $table->dateTime('created_at')->index();

            // Identifiers compare byte for byte, as on PostgreSQL and SQLite: MySQL and
            // MariaDB default to a case-insensitive collation, and utf8mb4_bin pads
            // trailing spaces, so they need a binary NO PAD one.
            $connection = Schema::getConnection();

            if ($connection instanceof MySqlConnection) {
                $binaryCollation = $connection->isMaria() ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin';
                $userIdentifier->collation($binaryCollation);
                $correlationId->collation($binaryCollation);
            }
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('oauth_consent_records');
    }
};
