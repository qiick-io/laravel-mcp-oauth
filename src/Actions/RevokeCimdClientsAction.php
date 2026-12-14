<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Contracts\AuditLoggerContract;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Models\OAuthClientMetadata;

/**
 * Invalidates credentials on the Passport primary and preserves registrations.
 * Each client commits independently so an interrupted sweep can resume.
 *
 * @internal
 */
final class RevokeCimdClientsAction
{
    private const string REGISTRATION_SOURCE = 'cimd';

    public function __construct(
        private readonly RevokeGrantTokensAction $revokeGrantTokens,
        private readonly GrantStoreContract $grantStore,
        private readonly AuditLoggerContract $auditLogger,
    ) {}

    public function execute(): int
    {
        $clients = Passport::client()->newQuery()->useWritePdo()
            ->whereIn('id', OAuthClientMetadata::query()
                ->where('registration_source', self::REGISTRATION_SOURCE)
                ->select('client_id'))
            ->where('revoked', false)
            ->lazyById();
        $processedClientCount = 0;

        foreach ($clients as $client) {
            if ($this->revokeCredentials($client)) {
                $processedClientCount++;
            }
        }

        return $processedClientCount;
    }

    private function revokeCredentials(Client $client): bool
    {
        /** @var string $clientId Passport MCP client identifiers are UUID strings. */
        $clientId = $client->getKey();

        /** @var bool $wasProcessed Laravel 12 types transaction() as mixed. */
        $wasProcessed = $client->getConnection()->transaction(function () use ($clientId): bool {
            // Companion reclassification and approvals use the same metadata row lock.
            $metadata = OAuthClientMetadata::query()->where('client_id', $clientId)
                ->where('registration_source', self::REGISTRATION_SOURCE)
                ->whereNull('revoked_at')
                ->lockForUpdate()
                ->first();

            if ($metadata === null) {
                return false;
            }

            $this->revokeLockedClient($clientId, 'operator');

            return true;
        });

        return $wasProcessed;
    }

    /**
     * Revokes every token, code, binding and product grant of one client and
     * records why. The caller holds the client's metadata row lock; the
     * product's grant rows go next, before any Passport row (see BlockClientAction).
     *
     * @param  'operator'|'metadata_document_changed'|'metadata_document_client_id_mismatch'|'companion_definition_changed'  $cause
     */
    public function revokeLockedClient(string $clientId, string $cause): void
    {
        $this->grantStore->revokeAllForClient($clientId, null, RevocationReasonEnum::Security);
        $this->revokeGrantTokens->revokeForClient($clientId, RevocationReasonEnum::Security);
        $this->auditLogger->record('oauth_cimd_credentials_revoked', null, null, ['client_id' => $clientId, 'cause' => $cause]);
    }
}
