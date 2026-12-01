<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Illuminate\Database\Connection;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\Query\Expression;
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
     * @param  array<string, array{registered: Builder, unclassified: Builder}>  $credentialClasses  Passport table => that credential query split by whether the client has a metadata row, each with its condition in the statement
     * @param  array{exchanges: string, refresh_tokens: string, auth_codes: string, access_tokens: string, blocked_hosts: string, consent_records: string}  $tables  store role => configured table (Passport models may rename theirs)
     */
    private function __construct(
        public Connection $connection,
        public array $tables,
        public array $credentials,
        public array $credentialClasses,
        public Builder $detachedRefreshTokens,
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
        $client = Passport::client();
        $connection = $consent->getConnection();

        // Consent records and host blocks use the default connection; code
        // exchanges and client metadata share Passport's (passport.connection);
        // each Passport model can be swapped on its own.
        foreach ([$exchange, $authCode, $accessToken, $refreshToken, $client] as $store) {
            if ($store->getConnection() !== $connection) {
                throw new LogicException("MCP OAuth {$operation} requires its stores to share a database connection.");
            }
        }

        $subjectConsent = $connection->table($consent->getTable())->useWritePdo()->where(function (Builder $query) use ($userId, $publicIds): void {
            $query->where('user_identifier', $userId)
                ->orWhere(fn (Builder $unlinked) => $unlinked->whereNull('user_identifier')->whereIn('grant_id', $publicIds));
        });
        $subjectBlocks = $connection->table($blockedHost->getTable())->useWritePdo();
        $engine = self::engine($connection);
        self::whereUserKey($subjectBlocks, 'created_by', $userId, $engine);

        // Every Passport credential of the person, whatever the client, as long
        // as the client serves the person's user provider. The metadata row
        // marks a client as the package's, but a row lost (a client restored
        // under its old id while the orphan sweep ran) must never hide personal
        // data, and a lost marker looks exactly like a product's own client:
        // those credentials are "unclassified". The same user key can belong to
        // another person in another provider, so the client's provider decides,
        // as in Passport: a client without one serves the `api` guard's provider.
        $subjectProvider = config('auth.guards.api.provider');
        $subjectClientIds = $connection->table($client->getTable())->select($client->getKeyName())->where(
            static fn (Builder $clients): Builder => $clients->whereNull('provider')->when(
                is_string($subjectProvider),
                static fn (Builder $named): Builder => $named->orWhere('provider', $subjectProvider),
            ),
        );
        $registeredClientIds = $connection->table($clientMetadata->getTable())->select('client_id');
        $subjectCodes = $connection->table($authCode->getTable())->useWritePdo()->whereIn('client_id', clone $subjectClientIds);
        self::whereUserKey($subjectCodes, 'user_id', $userId, $engine);
        $subjectTokens = $connection->table($accessToken->getTable())->useWritePdo()->whereIn('client_id', clone $subjectClientIds);
        self::whereUserKey($subjectTokens, 'user_id', $userId, $engine);
        $accessTokenId = self::exactAccessTokenId($connection);
        $refreshTokensOf = static fn (Builder $tokens): Builder => $connection->table($refreshToken->getTable())->useWritePdo()
            ->whereIn($accessTokenId, (clone $tokens)->select('id'));
        $registeredTokens = (clone $subjectTokens)->whereIn('client_id', clone $registeredClientIds);
        $unclassifiedTokens = (clone $subjectTokens)->whereNotIn('client_id', clone $registeredClientIds);
        // Passport's own purge deletes an expired access token before its refresh
        // token: such a refresh token names no user any more, so it is nobody's.
        $detachedRefreshTokens = $connection->table($refreshToken->getTable())->useWritePdo()
            ->whereNotIn($accessTokenId, $connection->table($accessToken->getTable())->select('id'));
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
            $refreshToken->getTable() => $refreshTokensOf($subjectTokens),
            $authCode->getTable() => $subjectCodes,
            $accessToken->getTable() => $subjectTokens,
        ], [
            $refreshToken->getTable() => ['registered' => $refreshTokensOf($registeredTokens), 'unclassified' => $refreshTokensOf($unclassifiedTokens)],
            $authCode->getTable() => [
                'registered' => (clone $subjectCodes)->whereIn('client_id', clone $registeredClientIds),
                'unclassified' => (clone $subjectCodes)->whereNotIn('client_id', clone $registeredClientIds),
            ],
            $accessToken->getTable() => ['registered' => $registeredTokens, 'unclassified' => $unclassifiedTokens],
        ], $detachedRefreshTokens, $clientMetadata->getTable(), $blockedHost->getTable(), $subjectBlocks, $consent->getTable(), $subjectConsent);
    }

    /**
     * `access_token_id` of Passport's refresh tokens, compared byte for byte.
     * SQLite keeps a column's declared collation through a comparison, so a
     * NOCASE column would match another token's id; the other engines compare
     * these ids as declared.
     *
     * @return Expression<'"access_token_id" collate binary'>|'access_token_id'
     */
    public static function exactAccessTokenId(Connection $connection): Expression|string
    {
        return $connection->getDriverName() === 'sqlite' ? new Expression('"access_token_id" collate binary') : 'access_token_id';
    }

    /**
     * A textual comparison prevents MySQL from coercing a key to an unrelated
     * integer. On MySQL and MariaDB the column is first converted to utf8mb4,
     * whatever its own character set, then compared in a binary NO PAD
     * collation: the connection's case-insensitive one would match 'Alice' to
     * 'alice', and a cast to raw bytes would match a latin1 'Ã©' to a UTF-8
     * 'é'. The key arrives in the connection's character set, which Laravel
     * sets to utf8mb4. SQLite keeps the column's collation through the cast,
     * so it compares in BINARY.
     *
     * @param  'created_by'|'user_id'  $column
     * @param  'mariadb'|'mysql'|'sqlite'|'other'  $engine
     */
    private static function whereUserKey(Builder $query, string $column, #[SensitiveParameter] string $userId, string $engine): void
    {
        if (ctype_digit($userId) && (string) (int) $userId === $userId) {
            // Allow the engine to use the normal lookup index for bigint keys.
            $query->where($column, $userId);
        }

        $query->whereRaw(match ($engine) {
            'mariadb' => "cast({$column} as char character set utf8mb4) collate utf8mb4_nopad_bin = ?",
            'mysql' => "cast({$column} as char character set utf8mb4) collate utf8mb4_0900_bin = ?",
            'sqlite' => "cast({$column} as text) collate binary = ?",
            'other' => "cast({$column} as text) = ?",
        }, [$userId]);
    }

    /** @return 'mariadb'|'mysql'|'sqlite'|'other' */
    private static function engine(Connection $connection): string
    {
        return match (true) {
            $connection->getDriverName() === 'mariadb', $connection instanceof MySqlConnection && $connection->isMaria() => 'mariadb',
            $connection->getDriverName() === 'mysql' => 'mysql',
            $connection->getDriverName() === 'sqlite' => 'sqlite',
            default => 'other',
        };
    }
}
