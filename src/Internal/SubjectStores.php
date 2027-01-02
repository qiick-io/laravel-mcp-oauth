<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\Connection;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Query\Builder;
use InvalidArgumentException;
use Laravel\Passport\Passport;
use LogicException;
use Qiick\McpOAuth\Data\GrantBindingData;
use Qiick\McpOAuth\Exceptions\AmbiguousSubjectAttributionException;
use Qiick\McpOAuth\Models\OAuthAuthCodeExchange;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Models\OAuthClientMetadata;
use Qiick\McpOAuth\Models\OAuthConsentRecord;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\PendingRevocationsService;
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
     * @param  array{exchanges: string, refresh_tokens: string, auth_codes: string, access_tokens: string, pending_revocations: string, bindings: string, blocked_hosts: string, consent_records: string}  $tables  store role => configured table (Passport models may rename theirs)
     */
    private function __construct(
        public Connection $connection,
        public array $tables,
        public array $credentials,
        public string $clientMetadataTable,
        public string $blockedHostsTable,
        public Builder $blockedHosts,
        public string $consentRecordsTable,
        public Builder $consentRecords,
    ) {}

    /**
     * @param  list<string>  $publicIds  validated grant UUIDs of the person
     *
     * @throws InvalidArgumentException if the user key is empty or has surrounding whitespace
     * @throws LogicException if the stores do not share one connection
     * @throws AmbiguousSubjectAttributionException if a user key may name more than one person
     */
    public static function of(#[SensitiveParameter] string $userId, #[SensitiveParameter] array $publicIds, string $operation, ?string $organisationId = null): self
    {
        // An empty or padded key matches no row, and an all-zero report would
        // read as a completed erasure. Text keys stay as they are, '0042' included.
        if ($userId === '' || trim($userId) !== $userId) {
            throw new InvalidArgumentException("Invalid MCP OAuth {$operation} user identifier.");
        }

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

        $attribution = app(SubjectAttribution::class);
        $attributionProblems = $attribution->problems();

        if ($attributionProblems !== []) {
            throw AmbiguousSubjectAttributionException::because($attributionProblems);
        }

        $subjectConsent = $connection->table($consent->getTable())->useWritePdo()->where(function (Builder $query) use ($userId, $publicIds): void {
            $query->where('user_identifier', $userId)
                ->orWhere(fn (Builder $unlinked) => $unlinked->whereNull('user_identifier')->whereIn('grant_id', $publicIds));
        });
        $subjectBlocks = $connection->table($blockedHost->getTable())->useWritePdo();
        $engine = self::engine($connection);
        self::whereUserKey($subjectBlocks, 'created_by', $userId, $engine);

        // Every Passport credential of the person whose client still exists:
        // SubjectAttribution has established that every client serves the
        // subject provider, so the user key names the person. A credential whose
        // client row is gone names no provider and is attributed to no one;
        // mcp-oauth:prune-unused-clients deletes it. The metadata row only says
        // whether the package registered the client (`client_registered`).
        // The provider is required in the query itself, not only by the check
        // above: a client of another provider added since cannot slip in.
        $subjectClientIds = $connection->table($client->getTable())->useWritePdo()->select($client->getKeyName())->where(
            static function (Builder $clients) use ($attribution, $engine): void {
                self::whereExact($clients, 'provider', (string) $attribution->subjectProvider(), $engine);

                if ($attribution->allowsProviderlessClients()) {
                    $clients->orWhereNull('provider');
                }
            },
        );
        $subjectCodes = $connection->table($authCode->getTable())->useWritePdo()->whereIn('client_id', clone $subjectClientIds);
        self::whereUserKey($subjectCodes, 'user_id', $userId, $engine);
        $subjectTokens = $connection->table($accessToken->getTable())->useWritePdo()->whereIn('client_id', clone $subjectClientIds);
        self::whereUserKey($subjectTokens, 'user_id', $userId, $engine);
        $refreshTokensOf = static fn (Builder $tokens): Builder => $connection->table($refreshToken->getTable())->useWritePdo()
            ->whereIn(new ExactAccessTokenIdExpression, (clone $tokens)->select('id'));
        $subjectExchanges = $connection->table($exchange->getTable())->useWritePdo()
            ->where(function (Builder $rows) use ($userId, $subjectCodes, $subjectConsent, $publicIds): void {
                $rows->where('user_identifier', $userId)
                    ->orWhere(fn (Builder $unlinked) => $unlinked->whereNull('user_identifier')->where(fn (Builder $linked) => $linked
                        ->whereIn('auth_code_id', (clone $subjectCodes)->select('id'))
                        ->orWhereIn('grant_id', (clone $subjectConsent)->select('grant_id'))
                        ->orWhereIn('grant_id', $publicIds)));
            });
        $subjectBindings = GrantBindingsService::query()->where('user_identifier', $userId);
        $subjectPendingRevocations = PendingRevocationsService::query()->where('user_identifier', $userId);

        if ($organisationId !== null) {
            $subjectConsent->where('organisation_id', $organisationId);
            // Tenant snapshots always record the user from the approved grant.
            // The broad legacy fallback above needs Passport and has no tenant proof.
            $subjectExchanges = $connection->table($exchange->getTable())->useWritePdo()
                ->where('organisation_id', $organisationId)->where('user_identifier', $userId);
            $subjectBindings->where('organisation_id', $organisationId);
            // A revoke in flight has the tenant of its grant's binding.
            $subjectPendingRevocations->whereIn('grant_id', (clone $subjectBindings)->select('grant_id'));
            // Only package credentials with a verified tenant snapshot qualify.
            // There is no tenant attribution on unrelated Passport credentials
            // or the instance-wide blocklist.
            $subjectBlocks->whereRaw('1 = 0');
            $subjectCodes->whereIn(new ExactTextColumnExpression('id', $engine), $connection->table($exchange->getTable())->select('auth_code_id')
                ->where('organisation_id', $organisationId)->where('user_identifier', $userId));

            $bindingColumn = GrantBindingColumn::from(app(ConfigRepository::class));
            $accessTokenTable = $accessToken->getTable();
            $subjectTokens->whereExists((clone $subjectBindings)->selectRaw('1')
                ->whereColumn(GrantBindingData::TABLE.'.client_id', "{$accessTokenTable}.client_id")
                ->whereColumn(new ExactTextColumnExpression("{$accessTokenTable}.{$bindingColumn}", $engine), GrantBindingData::TABLE.'.passport_binding_key'));
        }

        // Revocation and erasure both acquire refresh, access and code locks
        // in that order. Full erasure retains the codes until their legacy
        // exchange evidence has been attributed; scoped code attribution uses
        // the exchange snapshots so the same dependency runs in reverse.
        $tokens = [
            $refreshToken->getTable() => $refreshTokensOf($subjectTokens),
            $accessToken->getTable() => $subjectTokens,
        ];
        $codes = [$authCode->getTable() => $subjectCodes];
        $exchanges = [$exchange->getTable() => $subjectExchanges];
        $credentials = $tokens + ($organisationId === null ? $exchanges + $codes : $codes + $exchanges);

        return new self($connection, [
            'exchanges' => $exchange->getTable(),
            'refresh_tokens' => $refreshToken->getTable(),
            'auth_codes' => $authCode->getTable(),
            'access_tokens' => $accessToken->getTable(),
            'pending_revocations' => PendingRevocationsService::TABLE,
            'bindings' => GrantBindingData::TABLE,
            'blocked_hosts' => $blockedHost->getTable(),
            'consent_records' => $consent->getTable(),
        ], $credentials + [
            // Before the bindings that name their grants. A revoke deletes its row after its Passport
            // writes, as this does, and a client's lock row (no grant) is never read here.
            PendingRevocationsService::TABLE => $subjectPendingRevocations,
            GrantBindingData::TABLE => $subjectBindings,
        ], $clientMetadata->getTable(), $blockedHost->getTable(), $subjectBlocks, $consent->getTable(), $subjectConsent);
    }

    /** The primary key a store's rows are paged and written by. */
    public function keyOf(string $table): string
    {
        return match ($table) {
            $this->tables['bindings'] => 'grant_id',
            $this->tables['exchanges'] => 'auth_code_id',
            default => 'id',
        };
    }

    /**
     * Refresh tokens whose access token is gone, on the primary: Passport's own
     * purge deletes an expired access token before its refresh token, which then
     * names no user and is nobody's. An anti-join,
     * never NOT IN: past work_mem PostgreSQL rescans a NOT IN list for every
     * refresh token, which does not finish on a large table.
     *
     * @param  bool  $isClientRequired  also treat an access token whose client is gone as gone
     */
    public static function detachedRefreshTokens(Connection $connection, bool $isClientRequired = false): Builder
    {
        $refreshTokenTable = Passport::refreshToken()->getTable();
        $accessTokenTable = Passport::token()->getTable();
        $client = Passport::client();
        $accessTokens = $connection->table($accessTokenTable)->selectRaw('1')
            // The exact comparison decides. The plain one, never stricter, lets
            // PostgreSQL use the primary key, whose collation is the column's.
            ->whereColumn("{$accessTokenTable}.id", "{$refreshTokenTable}.access_token_id")
            ->whereColumn(new ExactAccessTokenIdExpression, "{$accessTokenTable}.id");

        if ($isClientRequired) {
            $accessTokens->join($client->getTable(), $client->getQualifiedKeyName(), '=', "{$accessTokenTable}.client_id");
        }

        return $connection->table($refreshTokenTable)->useWritePdo()->whereNotExists($accessTokens);
    }

    /**
     * A textual comparison prevents MySQL from coercing a key to an unrelated
     * integer. On MySQL and MariaDB the column is first converted to utf8mb4,
     * whatever its own character set, then compared in a binary NO PAD
     * collation: the connection's case-insensitive one would match 'Alice' to
     * 'alice', and a cast to raw bytes would match a latin1 'Ã©' to a UTF-8
     * 'é'. The key arrives in the connection's character set, which Laravel
     * sets to utf8mb4. SQLite and PostgreSQL keep the column's collation
     * through the cast, which may be case-insensitive (NOCASE, a
     * nondeterministic ICU collation), so they compare in BINARY and "C".
     *
     * @param  'created_by'|'user_id'  $column
     * @param  'mariadb'|'mysql'|'sqlite'|'pgsql'|'other'  $engine
     */
    private static function whereUserKey(Builder $query, string $column, #[SensitiveParameter] string $userId, string $engine): void
    {
        if (ctype_digit($userId) && (string) (int) $userId === $userId) {
            // Allow the engine to use the normal lookup index for bigint keys.
            $query->where($column, $userId);
        }

        self::whereExact($query, $column, $userId, $engine);
    }

    /**
     * @param  'created_by'|'user_id'|'provider'  $column
     * @param  'mariadb'|'mysql'|'sqlite'|'pgsql'|'other'  $engine
     */
    private static function whereExact(Builder $query, string $column, #[SensitiveParameter] string $value, string $engine): void
    {
        $query->where(new ExactTextColumnExpression($column, $engine), $value);
    }

    /** @return 'mariadb'|'mysql'|'sqlite'|'pgsql'|'other' */
    private static function engine(Connection $connection): string
    {
        return match (true) {
            $connection->getDriverName() === 'mariadb', $connection instanceof MySqlConnection && $connection->isMaria() => 'mariadb',
            $connection->getDriverName() === 'mysql' => 'mysql',
            $connection->getDriverName() === 'sqlite' => 'sqlite',
            $connection->getDriverName() === 'pgsql' => 'pgsql',
            default => 'other',
        };
    }
}
