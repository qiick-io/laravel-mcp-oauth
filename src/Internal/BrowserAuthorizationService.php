<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

/** Keeps API credentials out of browser decisions while allowing a reverse proxy's Basic challenge.
 *
 * @internal
 */
final class BrowserAuthorizationService
{
    /** @param  list<string|null>  $authorization */
    public static function hasAllowedHeaders(array $authorization): bool
    {
        return $authorization === [] || (count($authorization) === 1 && is_string($authorization[0])
            && preg_match('~\ABasic[ \t]+[A-Za-z0-9+/]+=*\z~i', $authorization[0]) === 1);
    }
}
