<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Events;

/**
 * An OAuth client changed organisation ownership and its former credentials were retired.
 *
 * @api
 */
final readonly class McpClientOrganisationReassignedEvent
{
    public function __construct(
        public string $clientId,
        public ?string $previousOrganisationId,
        public ?string $organisationId,
    ) {}
}
