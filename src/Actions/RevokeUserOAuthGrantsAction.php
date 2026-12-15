<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Contracts\Auth\Authenticatable;
use InvalidArgumentException;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Services\PendingAuthorizationRequestService;

/** Invalidates a user's pending consents and OAuth grants after an account security change.
 *
 * @api
 */
final class RevokeUserOAuthGrantsAction
{
    public function __construct(
        private readonly GrantStoreContract $grants,
        private readonly PendingAuthorizationRequestService $pending,
        private readonly RevokeConnectedAppAction $revokeGrant,
    ) {}

    /** Call synchronously after committing the product's browser session or factor change. */
    public function execute(Authenticatable $user, RevocationReasonEnum $reason): void
    {
        if (! in_array($reason, [RevocationReasonEnum::SignedOutEverywhere, RevocationReasonEnum::TwoFactorReset,
            RevocationReasonEnum::TwoFactorDisabled, RevocationReasonEnum::SessionsRevoked], true)) {
            throw new InvalidArgumentException('Use an account security revocation reason.');
        }

        $userIdentifier = PassportUserIdentifier::of($user);
        $this->pending->duringGrantLifecycle($userIdentifier, function () use ($user, $userIdentifier, $reason): void {
            $this->pending->invalidateAfterAccountChange($userIdentifier);

            foreach ($this->grants->activeForUser($user) as $grant) {
                if ($grant->userIdentifier === $userIdentifier) {
                    $this->revokeGrant->revokeAfterAccountSecurityChange($grant, $reason);
                }
            }
        });
    }
}
