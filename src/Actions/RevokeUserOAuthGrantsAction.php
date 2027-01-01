<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Contracts\Auth\Authenticatable;
use InvalidArgumentException;
use LogicException;
use Qiick\McpOAuth\Contracts\AccountGrantStoreContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Exceptions\AccountGrantRevocationException;
use Qiick\McpOAuth\Internal\PassportUserIdentifier;
use Qiick\McpOAuth\Services\PendingAuthorizationRequestService;
use Throwable;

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

    /**
     * Call synchronously after the browser session or factor change commits.
     * For attribution, pass the initiating user resolved by Passport's user provider,
     * or null for unattended changes.
     */
    public function execute(Authenticatable $user, RevocationReasonEnum $reason, ?Authenticatable $actor = null): void
    {
        if (! $reason->isAccountSecurityChange()) {
            throw new InvalidArgumentException('Use an account security revocation reason.');
        }

        $grantStore = $this->grants;

        if (! $grantStore instanceof AccountGrantStoreContract) {
            throw new LogicException('Account revocation requires a grant store that reads every organisation.');
        }

        $userIdentifier = PassportUserIdentifier::of($user);
        $this->pending->duringGrantLifecycle($userIdentifier, function () use ($user, $userIdentifier, $reason, $grantStore, $actor): void {
            $this->pending->invalidateAfterAccountChange($userIdentifier);
            $failures = [];
            $pendingGrantIds = [];

            foreach ($grantStore->activeAcrossOrganisationsForUser($user) as $grant) {
                try {
                    if ($grant->userIdentifier !== $userIdentifier) {
                        throw new LogicException('The account grant store returned a grant for another account.');
                    }

                    if (! $this->revokeGrant->revokeAfterAccountSecurityChange($grant, $reason, $actor)) {
                        $pendingGrantIds[] = $grant->id;
                    }
                } catch (Throwable $failure) {
                    $failures[$grant->id] = $failure;
                }
            }

            if ($failures !== [] || $pendingGrantIds !== []) {
                throw new AccountGrantRevocationException($failures, $pendingGrantIds);
            }
        });
    }
}
