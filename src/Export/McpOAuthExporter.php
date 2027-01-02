<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Export;

use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use Illuminate\Support\Str;
use InvalidArgumentException;
use LogicException;
use PDOException;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Exceptions\AmbiguousSubjectAttributionException;
use Qiick\McpOAuth\Internal\KeysetPages;
use Qiick\McpOAuth\Internal\SubjectStores;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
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
 * reference only: its public id, what they did and when. Every Passport
 * credential of the person of an existing client is exported, with
 * `client_registered` false where the package did not register the client
 * (or its metadata row was lost). Credential ids
 * (Passport code, token and refresh token ids) are internal security material
 * and are left out entirely, like internal user keys and the product's grant
 * binding column; the person sets no secret of their own here. JSON columns
 * are exported as the JSON text they hold, instants as RFC 3339 UTC strings.
 *
 * @api
 */
final class McpOAuthExporter
{
    private const string REPEATABLE_READ = 'SET TRANSACTION ISOLATION LEVEL REPEATABLE READ';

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
     * @throws LogicException if the stores do not share a connection
     * @throws AmbiguousSubjectAttributionException if a user key may name more than one person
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

        if ($organisationId !== null && ! Str::isUuid($organisationId)) {
            throw new InvalidArgumentException('Invalid MCP OAuth export organisation identifier.');
        }

        $connection = (new OAuthConsentRecord)->getConnection();

        try {
            self::beforeSnapshot($connection);
            // The attribution check and every read after it share one
            // transaction on the primary, as in erasure, and one snapshot.
            /** @var array<string, array{basis: 'provided'|'observed', rows: list<array<string, scalar|null>>}> $export Laravel 12 types transaction() as mixed */
            $export = $connection->transaction(static function () use ($connection, $userId, $publicIds, $organisationId): array {
                self::startSnapshot($connection);
                $subjectStores = SubjectStores::of($userId, $publicIds, 'export', $organisationId === null ? null : strtolower($organisationId));
                $queries = [
                    ...$subjectStores->credentials,
                    $subjectStores->blockedHostsTable => $subjectStores->blockedHosts,
                    $subjectStores->consentRecordsTable => $subjectStores->consentRecords,
                ];
                $export = [];

                // Keyed by the configured table, the eraser's store names.
                foreach (self::stores() as $role => $store) {
                    $table = $subjectStores->tables[$role];

                    if ($role === 'access_tokens' && ! $subjectStores->connection->getSchemaBuilder()->hasColumn($table, 'audience')) {
                        // Export still works before the product adds the Passport audience column.
                        $store['columns'] = array_values(array_diff($store['columns'], ['audience']));
                    }

                    $registration = self::registration($subjectStores, $role);
                    $storageTimezone = $registration === null ? 'UTC' : date_default_timezone_get();
                    $export[$table] = ['basis' => $store['basis'], 'rows' => self::rows($queries[$table], $subjectStores->keyOf($table), $store, $registration, $storageTimezone)];
                }

                return $export;
            });
        } catch (PDOException) {
            // QueryException and DeadlockException (inside a caller transaction) repeat the bound subject values.
            throw new RuntimeException('MCP OAuth export could not access its data stores.');
        }

        return $export;
    }

    /**
     * The export reads every store in pages, so all of them must see one
     * snapshot: under READ COMMITTED a later page could see a revocation that an
     * earlier page did not. Only the transaction the export opens is raised to
     * REPEATABLE READ; inside a caller's transaction the export inherits that
     * transaction's snapshot and isolation. MySQL and MariaDB take the level
     * before the transaction starts, PostgreSQL as its first statement. SQLite
     * transactions are serializable already.
     */
    private static function beforeSnapshot(Connection $connection): void
    {
        if ($connection->transactionLevel() === 0 && in_array($connection->getDriverName(), ['mysql', 'mariadb'], true)) {
            $connection->statement(self::REPEATABLE_READ);
        }
    }

    private static function startSnapshot(Connection $connection): void
    {
        if ($connection->transactionLevel() === 1 && $connection->getDriverName() === 'pgsql') {
            $connection->statement(self::REPEATABLE_READ);
        }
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
     * @return array<'exchanges'|'refresh_tokens'|'auth_codes'|'access_tokens'|'pending_revocations'|'bindings'|'blocked_hosts'|'consent_records', array{basis: 'provided'|'observed', columns: list<string>, booleans: list<string>, instants: list<string>, reference?: string}> store role => projection
     */
    private static function stores(): array
    {
        return [
            'exchanges' => [
                'basis' => 'observed',
                'columns' => ['grant_id', 'organisation_id', 'expires_at', 'metadata', 'created_at'],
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
                'columns' => ['client_id', 'name', 'scopes', 'revoked', 'created_at', 'updated_at', 'expires_at', 'audience'],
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
            'pending_revocations' => [
                'basis' => 'observed',
                'columns' => ['grant_id', 'client_id', 'reason', 'created_at'],
                'booleans' => [],
                'instants' => ['created_at'],
            ],
            'bindings' => [
                'basis' => 'observed',
                'columns' => ['grant_id', 'client_id', 'organisation_id', 'principal_id', 'ceiling_principal_id', 'created_at', 'revoked_at', 'expires_at', 'revocation_reason', 'metadata'],
                'booleans' => [],
                'instants' => ['created_at', 'revoked_at', 'expires_at'],
            ],
            // Mixed in every row: the decision and scopes are the person's, the IP
            // address, user agent and request id observed. No row is wholly
            // provided, so the store keeps the conservative floor (fleet F37).
            'consent_records' => [
                'basis' => 'observed',
                'columns' => [
                    'id', 'client_id', 'grant_id', 'organisation_id', 'principal_id', 'decision', 'redirect_uri', 'redirect_host', 'client_name', 'metadata_document_host', 'resource', 'resource_scopes',
                    'requested_scopes', 'granted_scopes', 'role', 'resources', 'all_resources', 'attributes', 'consent_version',
                    'locale', 'ip_address', 'user_agent', 'correlation_id', 'retention_until', 'metadata', 'created_at',
                ],
                'booleans' => ['all_resources'],
                'instants' => ['retention_until', 'created_at'],
            ],
        ];
    }

    /**
     * For a Passport credential, a subquery counting whether its client has a
     * metadata row: `client_registered` is false for a credential the package
     * cannot classify (a product's own client, or one whose row was lost).
     */
    private static function registration(SubjectStores $subjectStores, string $role): ?Builder
    {
        $connection = $subjectStores->connection;
        $metadataTable = $subjectStores->clientMetadataTable;
        $table = $subjectStores->tables[$role];
        $accessTokens = $subjectStores->tables['access_tokens'];

        return match ($role) {
            'auth_codes', 'access_tokens' => $connection->table($metadataTable)->selectRaw('count(*)')->whereColumn("{$metadataTable}.client_id", "{$table}.client_id"),
            'refresh_tokens' => $connection->table($accessTokens)->selectRaw('count(*)')
                ->whereColumn("{$accessTokens}.id", "{$table}.access_token_id")
                ->whereIn("{$accessTokens}.client_id", $connection->table($metadataTable)->select('client_id')),
            default => null,
        };
    }

    /**
     * Reads the store's primary keys once, then its rows a page of those keys
     * at a time, in key order, so no statement loads a person's whole history
     * and the store is one snapshot: a row written meanwhile neither joins nor
     * leaves it. The pages share the export's transaction, as the attribution
     * check requires.
     *
     * shortcut: the keys are read whole, in one statement, for that snapshot;
     * page the read if one person's rows ever outgrow one result set.
     *
     * @param  array{columns: list<string>, booleans: list<string>, instants: list<string>, reference?: string}  $store
     * @return list<array<string, scalar|null>>
     */
    private static function rows(Builder $query, string $key, array $store, ?Builder $registration, string $storageTimezone): array
    {
        $rows = [];
        // By key alone: the subject's selection was applied once, when the keys were read.
        $projection = $query->newQuery()->useWritePdo()->from($query->from)->select($store['columns'])->orderBy($key);

        if ($registration !== null) {
            $projection->addSelect(['client_registered' => $registration]);
        }

        foreach (KeysetPages::current()->chunks((clone $query)->orderBy($key)->pluck($key)->all()) as $keys) {
            foreach ((clone $projection)->whereIn($key, $keys)->get() as $record) {
                $row = [];

                foreach ($store['columns'] as $column) {
                    /** @var scalar|null $value every exported column is a scalar column */
                    $value = $record->{$column};
                    $row[$column] = match (true) {
                        $value === null => null,
                        in_array($column, $store['booleans'], true) => (bool) $value,
                        in_array($column, $store['instants'], true) => Carbon::parse((string) $value, $storageTimezone)->utc()->format('Y-m-d\TH:i:s\Z'),
                        default => $value,
                    };
                }

                if ($registration !== null) {
                    /** @var int|string $registeredCount a count, a numeric string on some drivers */
                    $registeredCount = $record->client_registered;
                    $row['client_registered'] = (int) $registeredCount > 0;
                }

                if (isset($store['reference'])) {
                    $row['action'] = $store['reference'];
                }

                $rows[] = $row;

            }
        }

        return $rows;
    }
}
