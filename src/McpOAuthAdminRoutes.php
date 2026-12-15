<?php

declare(strict_types=1);

namespace Qiick\McpOAuth;

use Illuminate\Support\Facades\Route;
use Qiick\McpOAuth\Http\Controllers\AdminGrantOversightController;
use Qiick\McpOAuth\Http\Controllers\ClientAdminController;
use Qiick\McpOAuth\Http\Controllers\PruneUnusedClientsController;

/**
 * The admin routes for MCP clients and blocked hosts. The
 * product calls this inside its own admin group (`web`, `auth`, …) and names
 * the permission middleware every route also needs. They stay up while OAuth
 * is off, so an admin can still clean up.
 *
 * @api
 */
final class McpOAuthAdminRoutes
{
    /** Mount in the product's authenticated first-party browser group, with CSRF on DELETE. */
    public static function registerGrantOversight(string $permissionMiddleware): void
    {
        Route::middleware($permissionMiddleware)->prefix('mcp-oauth-organisations/{organisationId}/grants')
            ->whereUuid('organisationId')->name('mcp-oauth.admin.grants.')->group(static function (): void {
                Route::get('/', [AdminGrantOversightController::class, 'index'])->name('index');
                Route::delete('{grantId}', [AdminGrantOversightController::class, 'destroy'])->whereUuid('grantId')->name('destroy');
            });
    }

    public static function register(string $permissionMiddleware): void
    {
        Route::middleware($permissionMiddleware)->prefix('mcp-oauth-clients')->name('mcp-oauth.admin.')->group(static function (): void {
            Route::get('/', [ClientAdminController::class, 'index'])->name('index');
            Route::post('bulk-block', [ClientAdminController::class, 'bulkBlock'])->name('bulk-block');
            Route::post('prune-unused', PruneUnusedClientsController::class)->name('prune-unused');
            Route::post('blocked-hosts', [ClientAdminController::class, 'blockHost'])->name('blocked-hosts.store');
            Route::delete('blocked-hosts/{blockedHostId}', [ClientAdminController::class, 'unblockHost'])->whereUuid('blockedHostId')->name('blocked-hosts.destroy');
            Route::post('{clientId}/block', [ClientAdminController::class, 'block'])->whereUuid('clientId')->name('block');
        });
    }
}
