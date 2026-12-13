<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * A row for each person who opened a consent page; erasure turns it into a
 * tombstone, so a pending consent request written or read afterwards is refused.
 */
return new class extends Migration
{
    public function getConnection(): ?string
    {
        return $this->connection ?? config('passport.connection');
    }

    public function up(): void
    {
        Schema::create('oauth_pending_authorization_subjects', function (Blueprint $table): void {
            $table->string('subject_digest', 64)->primary();
            $table->dateTime('created_at');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('oauth_pending_authorization_subjects');
    }
};
