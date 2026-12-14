<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/** Adds bookkeeping without changing or decrypting a live signing key ring. */
return new class extends Migration
{
    public function getConnection(): ?string
    {
        return $this->connection ?? config('passport.connection');
    }

    public function up(): void
    {
        Schema::table('oauth_signing_keys', function (Blueprint $table): void {
            $table->unsignedSmallInteger('schema_version')->default(1);
            $table->dateTime('created_at')->nullable();
            $table->dateTime('updated_at')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('oauth_signing_keys', function (Blueprint $table): void {
            $table->dropColumn(['schema_version', 'created_at', 'updated_at']);
        });
    }
};
