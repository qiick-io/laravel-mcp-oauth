<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Models;

use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;
use LogicException;
use Qiick\McpOAuth\Models\Concerns\StoresUtcDatesTrait;

/**
 * Append-only consent evidence row. No updated_at; the model refuses
 * update and delete to protect the audit trail. The retention and erasure
 * operations use the query builder for their limited writes.
 *
 * @internal
 */
final class OAuthConsentRecord extends Model
{
    use HasUuids;
    use StoresUtcDatesTrait;

    /** Evidence is written once: no updated_at column. */
    public const null UPDATED_AT = null;

    protected $table = 'oauth_consent_records';

    // PCOV has no line coverage for a declared property's initializer.
    // @pest-mutate-ignore: RemoveArrayItem
    /**
     * @var list<string>
     */
    protected $fillable = [
        'client_id',
        'user_identifier',
        'grant_id',
        'organisation_id',
        'principal_id',
        'decision',
        'redirect_uri',
        'redirect_host',
        'client_name',
        'metadata_document_host',
        'resource',
        'resource_scopes',
        'requested_scopes',
        'granted_scopes',
        'role',
        'resources',
        'all_resources',
        'attributes',
        'consent_version',
        'locale',
        'ip_address',
        'user_agent',
        'correlation_id',
        'retention_until',
        'metadata',
        'schema_version',
        'created_at',
    ];

    /**
     * The redirect host the grant was approved for, named by the audit entry
     * of its revoke; null once its evidence is purged or for a grant
     * the package did not approve.
     */
    public static function redirectHostOfGrant(string $grantId): ?string
    {
        /** @var string|null $redirectHost */
        $redirectHost = self::query()
            ->where('grant_id', $grantId)
            ->where('decision', 'approved')
            ->value('redirect_host');

        return $redirectHost;
    }

    protected static function booted(): void
    {
        self::updating(static function (): never {
            throw new LogicException('oauth_consent_records is append-only; updates are refused.');
        });

        self::deleting(static function (): never {
            throw new LogicException('oauth_consent_records is append-only; deletes are refused.');
        });
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'requested_scopes' => 'array',
            'granted_scopes' => 'array',
            'resource_scopes' => 'array',
            'resources' => 'array',
            'attributes' => 'array',
            'all_resources' => 'boolean',
            'retention_until' => 'datetime',
            'metadata' => 'array',
            'schema_version' => 'integer',
        ];
    }
}
