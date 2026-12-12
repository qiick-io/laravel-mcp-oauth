<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Query\Expression;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Laravel\Passport\Passport;
use LogicException;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Events\McpClientOrganisationReassignedEvent;
use Qiick\McpOAuth\Models\OAuthClientMetadata;

/** Makes ownership changes final by retiring all approvals and Passport credentials in the same transaction.
 *
 * @api
 */
final class ReassignClientOrganisationAction
{
    public function __construct(
        private readonly GrantStoreContract $grantStore,
        private readonly RevokeGrantTokensAction $revokeGrantTokens,
        private readonly AuditLoggerContract $auditLogger,
    ) {}

    /** The product authorizes the transfer. Null assigns global ownership. Retrying the same assignment preserves current approvals. */
    public function execute(string $clientId, ?string $organisationId, ?Authenticatable $actor = null): void
    {
        if (! Str::isUuid($clientId) || ($organisationId !== null && ! Str::isUuid($organisationId))) {
            throw new InvalidArgumentException('OAuth client and organisation identifiers must be UUIDs.');
        }

        $clientId = strtolower($clientId);
        $organisationId = $organisationId === null ? null : strtolower($organisationId);
        $client = OAuthClientMetadata::query()->where('client_id', $clientId);
        $connection = $client->getConnection();

        foreach ([Passport::token(), Passport::refreshToken(), Passport::authCode()] as $credentialStore) {
            if ($credentialStore->getConnection() !== $connection) {
                throw new LogicException('OAuth client reassignment requires its stores to share a database connection.');
            }
        }

        $connection->transaction(function () use ($client, $clientId, $organisationId, $connection, $actor): void {
            // Write the same value to acquire the approval lock before reading, even on SQLite.
            (clone $client)->toBase()->update(['organisation_id' => new Expression('organisation_id')]);
            $metadata = $client->firstOrFail();

            /** @var string|null $previousOrganisationId */
            $previousOrganisationId = $metadata->getAttribute('organisation_id');

            if ($previousOrganisationId === $organisationId) {
                return;
            }

            // The product's grant rows before any Passport row (see BlockClientAction).
            $this->grantStore->revokeAllForClient($clientId, null, RevocationReasonEnum::Security);
            $this->revokeGrantTokens->revokeForClient($clientId, RevocationReasonEnum::Security);
            $this->auditLogger->record('oauth_client_organisation_reassigned', $actor, null, [
                'client_id' => $clientId,
                'previous_organisation_id' => $previousOrganisationId,
                'organisation_id' => $organisationId,
            ]);
            $client->toBase()->update([
                'organisation_id' => $organisationId,
                'updated_at' => $metadata->freshTimestampString(),
            ]);
            $connection->afterCommit(static fn () => event(new McpClientOrganisationReassignedEvent($clientId, $previousOrganisationId, $organisationId)));
        });
    }
}
