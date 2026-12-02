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
    /**
     * Call on the Passport primary inside the transaction that changes the product grant or its Access ceiling.
     * Retirement releases the principal references and advances the witness version once. A changed ceiling needs fresh consent.
     */
    public function execute(string $grantId): void
    {
        if (! Str::isUuid($grantId)) {
            throw new InvalidArgumentException('Invalid OAuth grant identifier.');
        }

        GrantBindingsService::retire(GrantBindingsService::query()->where('grant_id', strtolower($grantId)));
    }
}
