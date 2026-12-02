<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Support\Str;
use InvalidArgumentException;
use Qiick\McpOAuth\Services\GrantBindingsService;

/** Retires the OAuth binding in the product's grant revocation transaction.
 *
 * @api
 */
final class RetireGrantBindingAction
{
    /** Call on the Passport connection before changing the product grant. Repeated calls preserve the first retirement time. */
    public function execute(string $grantId): void
    {
        if (! Str::isUuid($grantId)) {
            throw new InvalidArgumentException('Invalid OAuth grant identifier.');
        }

        GrantBindingsService::retire(GrantBindingsService::query()->where('grant_id', strtolower($grantId)));
    }
}
