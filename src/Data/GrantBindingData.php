<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

/** Local credential witness for the Access perimeter. Created only after grant verification.
 *
 * @api
 */
final readonly class GrantBindingData
{
    public const string TABLE = 'oauth_grant_bindings';

    public function __construct(
        public string $grantId,
        public string $principalId,
        public string $ceilingPrincipalId,
        public ?string $organisationId,
        public int $ceilingVersion,
    ) {}
}
