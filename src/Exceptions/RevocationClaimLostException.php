<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Exceptions;

use RuntimeException;

/**
 * A Connected apps completion found its claim gone (erased) after it wrote its entry: thrown to roll
 * the entry back with the rest of the transaction.
 *
 * @internal
 */
final class RevocationClaimLostException extends RuntimeException {}
