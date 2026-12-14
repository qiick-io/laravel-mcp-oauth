<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/** Keeps in-flight revocations and existing client locks on the initial schema version. */
return new class extends Migration
{
    public function getConnection(): ?string
    {
        return $this->connection ?? config('passport.connection');
    }

    public function up(): void
    {
        Schema::table('oauth_pending_revocations', function (Blueprint $table): void {
            $table->unsignedSmallInteger('schema_version')->default(1);
        });
    }

    public function down(): void
    {
        Schema::table('oauth_pending_revocations', function (Blueprint $table): void {
            $table->dropColumn('schema_version');
        });
    }
};
