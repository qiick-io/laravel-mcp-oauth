<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Qiick\McpOAuth\Models\Concerns\UsesPassportConnectionTrait;

/**
 * The grant an authorization code was consumed under, so a code presented
 * again can revoke the tokens issued with it (OneShotAuthCodeRepository).
 *
 * A row is needed only while its grant is active;
 * `mcp-oauth:prune-auth-code-exchanges` deletes the others.
 *
 * @property string $auth_code_id
 * @property string $grant_id
 * @property string|null $organisation_id
 * @property Carbon|null $expires_at Pending codes carry their expiry. Consumed codes carry null.
 * @property array<string, mixed>|null $metadata
 * @property int $schema_version
 * @property Carbon $created_at
 *
 * @internal
 */
final class OAuthAuthCodeExchange extends Model
{
    use UsesPassportConnectionTrait;

    /** The row records when it was written; it has no updated_at column. */
    public const null UPDATED_AT = null;

    // PCOV has no line coverage for a declared property's initializer.
    // @pest-mutate-ignore: FalseToTrue
    public $incrementing = false;

    protected $table = 'oauth_auth_code_exchanges';

    protected $primaryKey = 'auth_code_id';

    protected $keyType = 'string';

    // PCOV has no line coverage for a declared property's initializer.
    // @pest-mutate-ignore: RemoveArrayItem
    /**
     * @var list<string>
     */
    protected $fillable = ['auth_code_id', 'grant_id', 'user_identifier', 'organisation_id', 'metadata', 'expires_at'];

    /**
     * `created_at` has no time zone and no database default, so it is written
     * here in UTC whatever `app.timezone` is.
     */
    public function freshTimestamp(): Carbon
    {
        return Carbon::now('UTC');
    }

    /**
     * `schema_version` is an int on every engine (PostgreSQL and MySQL drivers
     * may return a numeric string).
     *
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'metadata' => 'array',
            'expires_at' => 'datetime',
            'schema_version' => 'integer',
        ];
    }
}
