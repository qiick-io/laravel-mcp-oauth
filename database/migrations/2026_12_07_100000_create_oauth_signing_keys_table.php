<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/** Stores one encrypted signing key ring on the same primary as the OAuth tokens. */
return new class extends Migration
{
    public function getConnection(): ?string
    {
        return $this->connection ?? config('passport.connection');
    }

    public function up(): void
    {
        Schema::create('oauth_signing_keys', function (Blueprint $table): void {
            $table->string('id', 16)->primary();
            $table->uuid('revision');
            $table->text('ciphertext');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('oauth_signing_keys');
    }
};
