<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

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
            $table->foreignUuid('principal_id')->index()->constrained('principals')->restrictOnDelete();
            $table->foreignUuid('ceiling_principal_id')->unique()->constrained('principals')->restrictOnDelete();
            $table->index(['client_id', 'principal_id', 'revoked_at'], 'oauth_binding_client_principal_index');
            $table->index(['organisation_id', 'user_identifier'], 'oauth_binding_organisation_user_index');
            // Retire the witness before changing the product grant, so SQL already denies it.
            $table->dateTime('revoked_at')->nullable()->index();
            $table->dateTime('expires_at')->nullable()->index();
            $table->unsignedSmallInteger('ceiling_version')->default(1);
            $table->dateTime('created_at');

            $connection = Schema::getConnection();

            if ($connection instanceof MySqlConnection) {
                $binaryCollation = $connection->isMaria() ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin';
                $userIdentifier->collation($binaryCollation);
                $bindingKey->collation($binaryCollation);
            }
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('oauth_grant_bindings');
    }
};
