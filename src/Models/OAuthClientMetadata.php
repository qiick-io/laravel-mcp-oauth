<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Illuminate\Database\SQLiteConnection;
use Illuminate\Support\Str;
use Laravel\Passport\Client;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Builders\ClientMetadataBuilder;
use Qiick\McpOAuth\Models\Concerns\StoresUtcDatesTrait;
use Qiick\McpOAuth\Models\Concerns\UsesPassportConnectionTrait;

/**
 * Eloquent row for oauth_client_metadata (RFC 7591 side table). UUID v7 primary
 * key via {@see HasUuids}; Passport's oauth_clients is never altered.
 *
 * @internal
 */
final class OAuthClientMetadata extends Model
{
    use HasUuids;
    use StoresUtcDatesTrait;
    use UsesPassportConnectionTrait;

    public const string ORGANISATION_GUARD_TRIGGER = 'oauth_client_organisation_guard';

    protected $table = 'oauth_client_metadata';

    // PCOV has no line coverage for a declared property's initializer.
    // @pest-mutate-ignore: RemoveArrayItem
    /**
     * @var list<string>
     */
    protected $fillable = [
        'client_id',
        'organisation_id',
        'registration_source',
        'spec_revision',
        'application_type',
        'client_uri',
        'logo_uri',
        'tos_uri',
        'policy_uri',
        'contacts',
        'software_id',
        'software_version',
        'software_statement',
        'token_endpoint_auth_method',
        'jwks_uri',
        'jwks',
        'client_id_issued_at',
        'first_authorized_at',
        'client_secret_expires_at',
        'metadata_document_url',
        'metadata_document_url_digest',
        'metadata_document',
        'metadata_document_etag',
        'metadata_document_fetched_at',
        'metadata_document_expires_at',
        'metadata_document_status',
        'metadata_document_error',
        'require_pushed_authorization_requests',
        'dpop_bound_access_tokens',
        'has_per_install_grants',
        'revoked_at',
        'revocation_reason',
        'retention_until',
        'metadata',
        'schema_version',
    ];

    public function newEloquentBuilder($query): ClientMetadataBuilder
    {
        return new ClientMetadataBuilder($query);
    }

    /**
     * Metadata whose Passport client is gone: deleted outside the package. No
     * foreign key covers it, because a freshly published Passport migration
     * sorts after this package's (Laravel re-dates it on publish), so
     * `mcp-oauth:prune-unused-clients` deletes these rows instead.
     *
     * @return Builder<self>
     */
    public static function orphaned(): Builder
    {
        $client = Passport::client();

        // The table, not the model: a global scope on the product's client model
        // must not make a live client look deleted.
        return self::query()->whereNotExists(self::passportClientRows()->selectRaw('1')
            ->whereColumn($client->getQualifiedKeyName(), (new self)->qualifyColumn('client_id')));
    }

    private static function passportClientRows(): QueryBuilder
    {
        $client = Passport::client();

        return $client->getConnection()->table($client->getTable());
    }

    /**
     * A client the package registered (DCR writes this row). Only those reach
     * the authorize and token endpoints and get their tokens bound: a
     * product's own Passport client never becomes an unbound MCP client.
     */
    public static function isRegisteredClient(Client|string $client): bool
    {
        return self::registeredQuery($client)?->exists() ?? false;
    }

    /** Serializes grant writes for this client in the caller's Passport transaction. */
    public static function lockForGrantWrite(string $clientId): ?self
    {
        $metadata = self::registeredQuery($clientId);

        if ($metadata === null) {
            return null;
        }

        if ($metadata->getConnection() instanceof SQLiteConnection) {
            // SQLite ignores FOR UPDATE. Acquire its write lock before reading
            // so a deferred transaction never has to upgrade its read lock.
            (clone $metadata)->where('has_per_install_grants', true)->toBase()->update(['has_per_install_grants' => true]);
        }

        return $metadata->lockForUpdate()->first();
    }

    /**
     * The identifier a registered client uses on the wire: its metadata
     * document URL (CIMD, Companion), else its Passport UUID. Null for a
     * client the package did not register.
     */
    public static function wireClientIdOf(string $clientId): ?string
    {
        $metadata = self::registeredQuery($clientId)?->first();
        $url = $metadata?->getAttribute('metadata_document_url');

        return $metadata === null ? null : (is_string($url) ? $url : $clientId);
    }

    /**
     * The package registers UUID clients only, so a product client with
     * another key (a legacy numeric one) never reaches PostgreSQL's uuid column.
     *
     * @return Builder<self>|null
     */
    private static function registeredQuery(Client|string $client): ?Builder
    {
        $clientId = $client instanceof Client ? $client->getKey() : $client;

        return is_string($clientId) && Str::isUuid($clientId) ? self::query()->useWritePdo()->where('client_id', $clientId) : null;
    }

    /** The flag belongs to trusted enrollment and is unavailable to DCR or fetched CIMD. */
    public static function isPerInstallClient(string $clientId): bool
    {
        return self::query()->useWritePdo()
            ->where('client_id', $clientId)
            ->where('registration_source', 'companion')
            ->where('has_per_install_grants', true)
            ->exists();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'contacts' => 'array',
            'jwks' => 'array',
            'metadata_document' => 'array',
            'metadata' => 'array',
            'client_id_issued_at' => 'datetime',
            'first_authorized_at' => 'datetime',
            'client_secret_expires_at' => 'datetime',
            'metadata_document_fetched_at' => 'datetime',
            'metadata_document_expires_at' => 'datetime',
            'require_pushed_authorization_requests' => 'boolean',
            'dpop_bound_access_tokens' => 'boolean',
            'has_per_install_grants' => 'boolean',
            'revoked_at' => 'datetime',
            'retention_until' => 'datetime',
            'schema_version' => 'integer',
        ];
    }
}
