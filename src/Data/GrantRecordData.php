<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

use DateTimeImmutable;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;

/**
 * Product grant as the package sees it. Ids are public UUID strings.
 *
 * @api
 */
final readonly class GrantRecordData
{
    /** @internal Hands the exact approved grant to Passport while it issues a code. */
    public const string APPROVED_GRANT_ATTRIBUTE = 'mcp_oauth_approved_grant';

    /**
     * @param  list<string>  $scopes
     * @param  array<string, scalar|list<scalar>|null>  $display
     * @param  array<string, scalar|list<scalar>|null>  $metadata  the product's own fields
     * @param  array<string, string>  $resourceScopes  immutable audience to wire scope pairs copied from the decision
     * @param  list<string>  $sensitiveScopes  immutable sensitive subset copied from the decision
     */
    public function __construct(
        public string $id,
        public string $clientId,
        public string $userIdentifier,
        public bool $isRevoked,
        public array $scopes,
        public ?DateTimeImmutable $authorizedAt,
        public ?DateTimeImmutable $lastUsedAt,
        public array $display = [],
        public ?DateTimeImmutable $revokedAt = null,
        public ?RevocationReasonEnum $revocationReason = null,
        public array $metadata = [],
        public array $resourceScopes = [],
        public ?GrantInstallationData $installation = null,
        public ?GrantBindingData $binding = null,
        public array $sensitiveScopes = [],
    ) {}

    /** Attaches the package-verified witness before the product authorizer or binder sees the grant. */
    public function withBinding(GrantBindingData $binding): self
    {
        return new self(
            $this->id,
            $this->clientId,
            $this->userIdentifier,
            $this->isRevoked,
            $this->scopes,
            $this->authorizedAt,
            $this->lastUsedAt,
            $this->display,
            $this->revokedAt,
            $this->revocationReason,
            $this->metadata,
            $this->resourceScopes,
            $this->installation,
            $binding,
            $this->sensitiveScopes,
        );
    }
}
