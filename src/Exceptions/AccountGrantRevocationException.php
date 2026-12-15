<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Exceptions;

use RuntimeException;
use Throwable;

/** Reports incomplete account revocation after every selected grant was attempted.
 *
 * @api
 */
final class AccountGrantRevocationException extends RuntimeException
{
    /**
     * @param  array<string, Throwable>  $failures  failures keyed by public grant ID
     * @param  list<string>  $pendingGrantIds  grants whose credentials were disabled while bookkeeping remains incomplete
     */
    public function __construct(public readonly array $failures, public readonly array $pendingGrantIds)
    {
        parent::__construct('OAuth account revocation did not complete for every grant.');
    }
}
