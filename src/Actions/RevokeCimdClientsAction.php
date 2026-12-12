<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Actions;

use Laravel\Passport\Passport;
use Qiick\McpOAuth\Models\OAuthClientMetadata;

/**
 * An incident response sweep over fetched clients on the Passport primary.
 * Each revocation commits independently so an interrupted run can resume.
 *
 * @internal
 */
final class RevokeCimdClientsAction
{
    private const string REGISTRATION_SOURCE = 'cimd';

    public function __construct(private readonly BlockClientAction $blockClient) {}

    public function execute(): int
    {
        $clients = Passport::client()->newQuery()->useWritePdo()
            ->whereIn('id', OAuthClientMetadata::query()
                ->where('registration_source', self::REGISTRATION_SOURCE)
                ->select('client_id'))
            ->where('revoked', false)
            ->lazyById();
        $revokedClientCount = 0;

        foreach ($clients as $client) {
            if ($this->blockClient->execute($client, null, self::REGISTRATION_SOURCE)) {
                $revokedClientCount++;
            }
        }

        return $revokedClientCount;
    }
}
