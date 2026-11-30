<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Export;

use Illuminate\Database\Query\Builder;
use Illuminate\Database\QueryException;
use Illuminate\Support\Carbon;
use Illuminate\Support\Str;
use InvalidArgumentException;
use LogicException;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Erasure\OrganisationScopeUnsupportedException;
use Qiick\McpOAuth\Internal\SubjectStores;
use RuntimeException;
use SensitiveParameter;

/**
 * GDPR Art. 15 / 20 export of one person's data held by this package (fleet
 * F37). It reads exactly the rows {@see McpOAuthEraser} erases, through the
 * same selection, writes nothing and logs nothing.
 *
 * Every store keeps its eraser name. Full rows only for records about the
 * person (their consent decisions, credentials and code exchanges). A host
 * block is instance-wide policy the person merely authored, so it is a
 * reference only: its public id, what they did and when. Credential ids
 * (Passport code, token and refresh token ids) are internal security material
 * and are left out entirely, like internal user keys and the product's grant
 * binding column; the person sets no secret of their own here. JSON columns
 * are exported as the JSON text they hold, instants as RFC 3339 UTC strings.
 *
 * @api
 */
final class McpOAuthExporter
{
    /**
     * Takes the eraser's arguments, minus the mode, the identifiers (the
     * package stores no free-text identifier to search) and the dry run.
     *
     * @api GDPR Art. 15 / 20 export of one person's data held by this package.
     *
     * @param  list<string>  $publicIds  the person's grant UUIDs, the same trust boundary as the eraser's
     * @return array<string, array{basis: 'provided'|'observed', rows: list<array<string, scalar|null>>}> store (the eraser's table name) => rows
     *
     * @throws InvalidArgumentException if the input fails validation
     * @throws OrganisationScopeUnsupportedException if an organisation is supplied
     * @throws LogicException if the stores do not share a connection
     */
    public function export(
        #[SensitiveParameter] string $userId,
        #[SensitiveParameter] string $userPublicId,
        #[SensitiveParameter] array $publicIds = [],
        #[SensitiveParameter] ?string $organisationId = null,
    ): array {
        if (! Str::isUuid($userPublicId)) {
            throw new InvalidArgumentException('Invalid MCP OAuth export user public identifier.');
        }

        foreach ($publicIds as $publicId) {
            if (! is_string($publicId) || ! Str::isUuid($publicId)) {
                throw new InvalidArgumentException('Invalid MCP OAuth export public identifier.');
            }
        }

        if ($organisationId !== null) {
            throw new OrganisationScopeUnsupportedException;
        }

        $subjectStores = SubjectStores::of($userId, $publicIds, 'export');
        $queries = [
            ...$subjectStores->credentials,
            $subjectStores->blockedHostsTable => $subjectStores->blockedHosts,
            $subjectStores->consentRecordsTable => $subjectStores->consentRecords,
        ];
        $export = [];

        try {
            // Keyed by the configured table, the eraser's store names.
            foreach (self::stores() as $role => $store) {
                $table = $subjectStores->tables[$role];
                $export[$table] = ['basis' => $store['basis'], 'rows' => self::rows($queries[$table], $store)];
            }
        } catch (QueryException) {
            // The framework includes bound subject values in QueryException messages.
            throw new RuntimeException('MCP OAuth export could not access its data stores.');
        }

        return $export;
    }

    /**
     * Per store: whether the person provided the data (portable, Art. 20) or
     * the package observed it (access only), and the exported columns.
     *
     * `reference` is the action of a record the person only authored.
     *
     * A method, not a class constant: pcov never covers a constant, so
     * mutation testing could not reach these lists.
     *
     * @return array<'exchanges'|'refresh_tokens'|'auth_codes'|'access_tokens'|'blocked_hosts'|'consent_records', array{basis: 'provided'|'observed', columns: list<string>, booleans: list<string>, instants: list<string>, reference?: string}> store role => projection
     */
    private static function stores(): array
    {
        return [
            'exchanges' => [
                'basis' => 'observed',
                'columns' => ['grant_id', 'expires_at', 'metadata', 'created_at'],
                'booleans' => [],
                'instants' => ['expires_at', 'created_at'],
            ],
            'refresh_tokens' => [
                'basis' => 'observed',
                'columns' => ['revoked', 'expires_at'],
                'booleans' => ['revoked'],
                'instants' => ['expires_at'],
            ],
            'auth_codes' => [
                'basis' => 'observed',
                'columns' => ['client_id', 'scopes', 'revoked', 'expires_at'],
                'booleans' => ['revoked'],
                'instants' => ['expires_at'],
            ],
            'access_tokens' => [
                'basis' => 'observed',
                'columns' => ['client_id', 'name', 'scopes', 'revoked', 'created_at', 'updated_at', 'expires_at'],
                'booleans' => ['revoked'],
                'instants' => ['created_at', 'updated_at', 'expires_at'],
            ],
            'blocked_hosts' => [
                'basis' => 'observed',
                'reference' => 'created',
                'columns' => ['public_id', 'created_at'],
                'booleans' => [],
                'instants' => ['created_at'],
            ],
            // Mixed in every row: the decision and scopes are the person's, the IP
            // address, user agent and request id observed. No row is wholly
            // provided, so the store keeps the conservative floor (fleet F37).
            'consent_records' => [
                'basis' => 'observed',
                'columns' => [
                    'id', 'client_id', 'grant_id', 'organisation_id', 'decision', 'redirect_uri', 'redirect_host', 'resource', 'resource_scopes',
                    'requested_scopes', 'granted_scopes', 'role', 'resources', 'all_resources', 'attributes', 'consent_version',
                    'locale', 'ip_address', 'user_agent', 'correlation_id', 'retention_until', 'metadata', 'created_at',
                ],
                'booleans' => ['all_resources'],
                'instants' => ['retention_until', 'created_at'],
            ],
        ];
    }

    /**
     * @param  array{columns: list<string>, booleans: list<string>, instants: list<string>, reference?: string}  $store
     * @return list<array<string, scalar|null>>
     */
    private static function rows(Builder $query, array $store): array
    {
        $rows = [];

        foreach ((clone $query)->select($store['columns'])->get() as $record) {
            $row = [];

            foreach ($store['columns'] as $column) {
                /** @var scalar|null $value every exported column is a scalar column */
                $value = $record->{$column};
                $row[$column] = match (true) {
                    $value === null => null,
                    in_array($column, $store['booleans'], true) => (bool) $value,
                    in_array($column, $store['instants'], true) => Carbon::parse((string) $value, 'UTC')->format('Y-m-d\TH:i:s\Z'),
                    default => $value,
                };
            }

            if (isset($store['reference'])) {
                $row['action'] = $store['reference'];
            }

            $rows[] = $row;
        }

        return $rows;
    }
}
