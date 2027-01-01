<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * A claimed Connected apps revocation (`oauth_pending_revocations`). The id is the current claim:
 * every claim gives the row a new one, so a holder whose lease was taken over finds it gone.
 *
 * @internal
 */
final readonly class PendingRevocationData
{
    private SensitiveParameterValue $claimId;

    public function __construct(
        #[SensitiveParameter] string $id,
        public string $clientId,
        public string $grantId,
        public RevocationReasonEnum $reason,
        public bool $isNew = true,
    ) {
        $this->claimId = new SensitiveParameterValue($id);
    }

    public function id(): string
    {
        /** @var string $id */
        $id = $this->claimId->getValue();

        return $id;
    }
}
