<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

/** Carries the verified OAuth audience and wire scope and the operation selected by the product.
 *
 * @api
 */
final readonly class GrantOperationData
{
    /** A null operation denotes transport admission before dispatch to a protected operation. */
    public function __construct(
        public string $resource,
        public string $scope,
        public ?string $operation,
    ) {}
}
