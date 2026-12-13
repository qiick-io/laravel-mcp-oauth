<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Connected apps revocations in flight, on the same primary as the OAuth tokens. A row is
 * committed before the product grant is written and deleted in the commit that records the
 * revoke, so a grant revoked by a store that commits on its own never loses its audit entry
 * (mcp-oauth:complete-revocations finishes it). A row without a grant or user is a client's
 * revocation lock, used when the client has no metadata row to lock.
 */
return new class extends Migration
{
    public function getConnection(): ?string
    {
        return $this->connection ?? config('passport.connection');
    }

    public function up(): void
    {
        Schema::create('oauth_pending_revocations', function (Blueprint $table): void {
            $table->uuid('id')->primary();
            $table->uuid('client_id');
            $table->uuid('grant_id')->nullable()->index();
            $userIdentifier = $table->string('user_identifier', 64)->nullable()->index();
            $table->string('reason', 32)->nullable();
            $table->dateTime('created_at')->index();

            $connection = Schema::getConnection();

            if ($connection instanceof MySqlConnection) {
                $userIdentifier->collation($connection->isMaria() ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin');
            }
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('oauth_pending_revocations');
    }
};
