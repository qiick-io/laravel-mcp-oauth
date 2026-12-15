<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Qiick\McpOAuth\Actions\RevokeConnectedAppAction;
use Qiick\McpOAuth\Contracts\AdminGrantOversightContract;
use Qiick\McpOAuth\Contracts\ConsentStepUpContract;
use Qiick\McpOAuth\Data\AdminGrantFiltersData;
use Qiick\McpOAuth\Data\AdminGrantOverviewData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Internal\BrowserAuthorizationService;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\ConflictHttpException;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/** Applies the live organisation policy before reading or revoking a grant through the admin UI.
 *
 * @internal
 */
final class AdminGrantOversightService
{
    public function __construct(
        private readonly AdminGrantOversightContract $oversight,
        private readonly RevokeConnectedAppAction $revokeGrant,
    ) {}

    public function overview(Request $request, string $organisationId, AdminGrantFiltersData $filters): AdminGrantOverviewData
    {
        $this->actor($request, $organisationId);

        $overview = $this->oversight->forOrganisation($organisationId, $filters);
        $grants = array_map(static function (array $grant): array {
            $reason = $grant['revocationReason'] === null ? null : RevocationReasonEnum::tryFrom($grant['revocationReason']);

            if ($reason?->isAccountSecurityChange() === true) {
                $grant['revocationReason'] = RevocationReasonEnum::Security->value;
            }

            return $grant;
        }, $overview->grants);

        return new AdminGrantOverviewData($grants, $overview->total, $overview->active, $overview->revoked);
    }

    public function revoke(Request $request, string $organisationId, string $grantId): void
    {
        $actor = $this->actor($request, $organisationId);
        $grant = $this->revocableGrant($organisationId, $grantId);

        if (! app()->bound(ConsentStepUpContract::class)) {
            throw new AccessDeniedHttpException('Administrator grant revocation requires product step-up.');
        }

        app(ConsentStepUpContract::class)->ensureConfirmed($request, $actor, 'mcp-oauth.admin-revoke', $organisationId.'/'.$grant->id);
        $isRevoked = $this->revokeGrant->revokeAsAdministrator($grant, $actor, function () use ($request, $organisationId, $grantId): void {
            $this->actor($request, $organisationId);
            $this->revocableGrant($organisationId, $grantId);
        });

        if (! $isRevoked) {
            throw new ConflictHttpException('Credentials are disabled. Grant revocation is still pending.');
        }
    }

    private function actor(Request $request, string $organisationId): Authenticatable
    {
        $actor = $request->user();

        if (! $request->hasSession() || ! BrowserAuthorizationService::hasAllowedHeaders($request->headers->all('Authorization')) || $actor === null
            || ! $this->oversight->canManageOrganisation($actor, $organisationId)) {
            throw new AccessDeniedHttpException('This organisation requires administrator browser access.');
        }

        return $actor;
    }

    private function revocableGrant(string $organisationId, string $grantId): GrantRecordData
    {
        $grant = $this->oversight->findInOrganisation($organisationId, $grantId);

        if ($grant === null || $grant->id !== $grantId || $grant->isRevoked) {
            throw new NotFoundHttpException;
        }

        if ($this->oversight->isProtectedUser($grant->userIdentifier)) {
            throw new AccessDeniedHttpException('This user’s grants are protected from administrator revocation.');
        }

        return $grant;
    }
}
