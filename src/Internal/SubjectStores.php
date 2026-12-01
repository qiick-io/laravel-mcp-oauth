<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Illuminate\Database\Connection;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Query\Builder;
use Laravel\Passport\Passport;
use LogicException;
use Qiick\McpOAuth\Models\OAuthAuthCodeExchange;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use SensitiveParameter;

/**
 * One person's rows in every store the package erases and exports. The eraser
 * and the exporter both read this inventory (fleet F37: the export mirrors the
 * erasure), so a store or a selection rule cannot reach one and miss the other.
 *
 * Each query reads the primary. Clone a query before narrowing it further.
 *
 * A row that names its owner (`user_identifier`) belongs to that owner only: a
 * grant id finds a row only once its owner was unlinked. The product passes the
 * person's matching internal and public user keys and the grant UUIDs it
 * verified as theirs.
 *
 * @internal
 */
final readonly class SubjectStores
{
    /**
     * @param  array<string, Builder>  $credentials  table => query, in safe delete order
     * @param  array<string, Builder>  $unclassifiedCredentials  table => the part of that credential query whose client has no metadata row
     * @param  array{exchanges: string, refresh_tokens: string, auth_codes: string, access_tokens: string, blocked_hosts: string, consent_records: string}  $tables  store role => configured table (Passport models may rename theirs)
     */
    private function __construct(
        public Connection $connection,
        public array $tables,
        public array $credentials,
        public array $unclassifiedCredentials,
        public string $clientMetadataTable,
        public string $blockedHostsTable,
        public Builder $blockedHosts,
        public string $consentRecordsTable,
        public Builder $consentRecords,
    ) {}

    /**
     * @param  list<string>  $publicIds  validated grant UUIDs of the person
     *
     * @throws LogicException if the stores do not share one connection
     */
    public static function of(#[SensitiveParameter] string $userId, #[SensitiveParameter] array $publicIds, string $operation): self
    {
        $consent = new OAuthConsentRecord;
        $blockedHost = new OAuthBlockedRedirectHost;
        $exchange = new OAuthAuthCodeExchange;
        $clientMetadata = new OAuthClientMetadata;
        $authCode = Passport::authCode();
        $accessToken = Passport::token();
        $refreshToken = Passport::refreshToken();
        $connection = $consent->getConnection();

        // Consent records and host blocks use the default connection; code
        // exchanges and client metadata share Passport's (passport.connection);
        // each Passport model can be swapped on its own.
        foreach ([$exchange, $authCode, $accessToken, $refreshToken] as $store) {
            if ($store->getConnection() !== $connection) {
                throw new LogicException("MCP OAuth {$operation} requires its stores to share a database connection.");
            }
        }

        $subjectConsent = $connection->table($consent->getTable())->useWritePdo()->where(function (Builder $query) use ($userId, $publicIds): void {
            $query->where('user_identifier', $userId)
                ->orWhere(fn (Builder $unlinked) => $unlinked->whereNull('user_identifier')->whereIn('grant_id', $publicIds));
        });
        $subjectBlocks = $connection->table($blockedHost->getTable())->useWritePdo();
        $mySqlBinaryCollation = self::mySqlBinaryCollation($connection);
        self::whereUserKey($subjectBlocks, 'created_by', $userId, $mySqlBinaryCollation);

        // Every Passport credential of the person, whatever the client. The
        // metadata row marks a client as the package's, but a row lost (a
        // client restored under its old id while the orphan sweep ran) must
        // never hide personal data, and a lost marker looks exactly like a
        // product's own client: those credentials are "unclassified".
        $registeredClientIds = $connection->table($clientMetadata->getTable())->select('client_id');
        $subjectCodes = $connection->table($authCode->getTable())->useWritePdo();
        self::whereUserKey($subjectCodes, 'user_id', $userId, $mySqlBinaryCollation);
        $subjectTokens = $connection->table($accessToken->getTable())->useWritePdo();
        self::whereUserKey($subjectTokens, 'user_id', $userId, $mySqlBinaryCollation);
        $subjectRefreshTokens = $connection->table($refreshToken->getTable())->useWritePdo()
            ->whereIn('access_token_id', (clone $subjectTokens)->select('id'));
        $unclassifiedTokens = (clone $subjectTokens)->whereNotIn('client_id', clone $registeredClientIds);
        $subjectExchanges = $connection->table($exchange->getTable())->useWritePdo()
            ->where('user_identifier', $userId)
            ->orWhere(fn (Builder $unlinked) => $unlinked->whereNull('user_identifier')->where(fn (Builder $linked) => $linked
                ->whereIn('auth_code_id', (clone $subjectCodes)->select('id'))
                ->orWhereIn('grant_id', (clone $subjectConsent)->select('grant_id'))
                ->orWhereIn('grant_id', $publicIds)));

        return new self($connection, [
            'exchanges' => $exchange->getTable(),
            'refresh_tokens' => $refreshToken->getTable(),
            'auth_codes' => $authCode->getTable(),
            'access_tokens' => $accessToken->getTable(),
            'blocked_hosts' => $blockedHost->getTable(),
            'consent_records' => $consent->getTable(),
        ], [
            $exchange->getTable() => $subjectExchanges,
            $refreshToken->getTable() => $subjectRefreshTokens,
            $authCode->getTable() => $subjectCodes,
            $accessToken->getTable() => $subjectTokens,
        ], [
            $refreshToken->getTable() => (clone $subjectRefreshTokens)->whereIn('access_token_id', (clone $unclassifiedTokens)->select('id')),
            $authCode->getTable() => (clone $subjectCodes)->whereNotIn('client_id', clone $registeredClientIds),
            $accessToken->getTable() => $unclassifiedTokens,
        ], $clientMetadata->getTable(), $blockedHost->getTable(), $subjectBlocks, $consent->getTable(), $subjectConsent);
    }

    /**
     * A textual comparison prevents MySQL from coercing a key to an unrelated
     * integer. On MySQL and MariaDB the column is first converted to utf8mb4,
     * whatever its own character set, then compared in a binary NO PAD
     * collation: the connection's case-insensitive one would match 'Alice' to
     * 'alice', and a cast to raw bytes would match a latin1 'Ã©' to a UTF-8
     * 'é'. The key arrives in the connection's character set, which Laravel
     * sets to utf8mb4.
     *
     * @param  'created_by'|'user_id'  $column
     * @param  'utf8mb4_nopad_bin'|'utf8mb4_0900_bin'|null  $mySqlBinaryCollation  null on other engines, which compare text byte for byte
     */
    private static function whereUserKey(Builder $query, string $column, #[SensitiveParameter] string $userId, ?string $mySqlBinaryCollation): void
    {
        if (ctype_digit($userId) && (string) (int) $userId === $userId) {
            // Allow the engine to use the normal lookup index for bigint keys.
            $query->where($column, $userId);
        }

        $query->whereRaw($mySqlBinaryCollation === null
            ? "cast({$column} as text) = ?"
            : "cast({$column} as char character set utf8mb4) collate {$mySqlBinaryCollation} = ?", [$userId]);
    }

    /** @return 'utf8mb4_nopad_bin'|'utf8mb4_0900_bin'|null */
    private static function mySqlBinaryCollation(Connection $connection): ?string
    {
        return match (true) {
            $connection->getDriverName() === 'mariadb', $connection instanceof MySqlConnection && $connection->isMaria() => 'utf8mb4_nopad_bin',
            $connection->getDriverName() === 'mysql' => 'utf8mb4_0900_bin',
            default => null,
        };
    }
}
