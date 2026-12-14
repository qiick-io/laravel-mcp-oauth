<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Tests\Support;

use Illuminate\Contracts\Auth\MustVerifyEmail;
use Illuminate\Foundation\Auth\User;
use Illuminate\Support\Facades\Schema;
use Laravel\Passport\Contracts\OAuthenticatable;
use Laravel\Passport\HasApiTokens;

/**
 * Minimal authenticatable on the Testbench `users` table, so the authorize
 * flow can sign a real user in through the session guard. It must verify its
 * email like a product's user, so the `verified` middleware on approve and
 * deny is exercised rather than waved through. Passport's `api` guard can
 * authenticate it, as a product's user.
 */
final class TestUser extends User implements MustVerifyEmail, OAuthenticatable
{
    use HasApiTokens;

    protected $table = 'users';

    protected $guarded = [];

    protected static function booted(): void
    {
        self::created(static function (self $user): void {
            if (Schema::hasTable('principals')) {
                TestGrantCeiling::owner((string) $user->getKey());
            }
        });
    }
}
