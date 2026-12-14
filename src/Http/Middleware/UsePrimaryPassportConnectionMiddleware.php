<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Laravel\Passport\Passport;
use Symfony\Component\HttpFoundation\Response;

/**
 * Passport's client repository uses ordinary Eloquent reads. OAuth requests
 * need committed primary state even when earlier requests wrote the client.
 *
 * @internal
 */
final class UsePrimaryPassportConnectionMiddleware
{
    /** @param  Closure(Request): Response  $next */
    public function handle(Request $request, Closure $next): Response
    {
        $connection = Passport::client()->getConnection();
        $replica = $connection->getRawReadPdo();
        $connection->setReadPdo(null);

        try {
            return $next($request);
        } finally {
            $connection->setReadPdo($replica);
        }
    }
}
