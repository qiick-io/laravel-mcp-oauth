<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Illuminate\Database\Query\Builder;
use Illuminate\Database\Query\Expression;
use Illuminate\Database\SQLiteConnection;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Data\GrantBindingData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Models\OAuthClientMetadata;

/** Reads the durable OAuth grant witness from the same primary as Access and Passport.
 *
 * @internal
 */
final class GrantBindingsService
{
    public static function query(): Builder
    {
        return Passport::token()->getConnection()->table(GrantBindingData::TABLE)->useWritePdo();
    }

    /** Locks the grant's binding until the caller's transaction ends. Returns whether it exists. */
    public static function lock(string $grantId): bool
    {
        if (Passport::token()->getConnection() instanceof SQLiteConnection) {
            // SQLite ignores FOR UPDATE. Acquire its writer lock before
            // reading the binding so a competing write cannot stale the snapshot.
            self::query()->whereRaw('1 = 0')->update(['grant_id' => new Expression('grant_id')]);
        }

        return self::query()->where('grant_id', $grantId)->lockForUpdate()->first(['grant_id']) !== null;
    }

    public function principalId(string $userIdentifier, ?string $organisationId): ?string
    {
        // Access's user_id is a bigint. Refuse noncanonical keys before the
        // database can coerce a Passport identifier into a different user.
        $userKey = filter_var($userIdentifier, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);

        if (! is_int($userKey) || (string) $userKey !== $userIdentifier) {
            return null;
        }

        /** @var string|null $principalId */
        $principalId = self::activePrincipals()->where('type', 'user')
            ->where('user_id', $userKey)->where('organisation_id', $organisationId)->value('id');

        return $principalId;
    }

    public function hasLiveCeiling(string $ceilingPrincipalId, string $principalId, ?string $organisationId): bool
    {
        if (! Str::isUuid($ceilingPrincipalId) || strtolower($ceilingPrincipalId) !== $ceilingPrincipalId) {
            return false;
        }

        $instant = Date::now('UTC');

        // This is a liveness precondition for minting credentials. Access evaluates
        // the complete arms, provenance, scope and predicates in each protected query.
        return self::activePrincipals()->where('id', $ceilingPrincipalId)->where('type', 'ceiling')
            ->whereNull('user_id')->where('owner_principal_id', $principalId)->where('organisation_id', $organisationId)
            ->whereExists(static function (Builder $grants) use ($instant, $organisationId): void {
                $grants->from('resource_grants')->whereColumn('principal_id', 'principals.id')
                    ->where('subject_kind', 'principal')->where('organisation_id', $organisationId)
                    ->where('effect', 'allow')->whereNull('revoked_at')
                    ->where(static fn (Builder $window): Builder => $window->whereNull('starts_at')->orWhere('starts_at', '<=', $instant))
                    ->where(static fn (Builder $window): Builder => $window->whereNull('expires_at')->orWhere('expires_at', '>', $instant));
            })->exists();
    }

    /** @phpstan-impure Each call rechecks the primary, including after minting or rotating a token. */
    public function activeFor(GrantRecordData $grant): ?GrantBindingData
    {
        /** @var object{principal_id: string, ceiling_principal_id: string, organisation_id: ?string, ceiling_version: int|numeric-string}|null $binding */
        $binding = self::query()->where('grant_id', $grant->id)->where('client_id', $grant->clientId)
            ->where('user_identifier', $grant->userIdentifier)->whereNull('revoked_at')
            ->whereNotNull(['principal_id', 'ceiling_principal_id'])
            ->where(static fn (Builder $window): Builder => $window->whereNull('expires_at')->orWhere('expires_at', '>', Date::now('UTC')))
            // The product can transfer a client independently of its existing grants.
            ->whereExists(static function (Builder $client): void {
                $client->from((new OAuthClientMetadata)->getTable())->whereColumn('client_id', GrantBindingData::TABLE.'.client_id')
                    ->where(static fn (Builder $organisation): Builder => $organisation->whereNull('organisation_id')
                        ->orWhereColumn('organisation_id', GrantBindingData::TABLE.'.organisation_id'));
            })
            ->first();

        if ($binding === null || $this->principalId($grant->userIdentifier, $binding->organisation_id) !== $binding->principal_id
            || ! $this->hasLiveCeiling($binding->ceiling_principal_id, $binding->principal_id, $binding->organisation_id)) {
            return null;
        }

        return new GrantBindingData($grant->id, $binding->principal_id, $binding->ceiling_principal_id, $binding->organisation_id, (int) $binding->ceiling_version);
    }

    /** Serialize with approval and other revokes before reading or writing grant state. */
    public static function retire(Builder $bindings, ?RevocationReasonEnum $reason = null): void
    {
        // The retired row preserves its grant identity for erasure and retention.
        // Its principal references and version belong only to the live witness.
        $retiredAt = Date::now('UTC');
        $bindings->whereNull('revoked_at')->increment('ceiling_version', extra: [
            'revoked_at' => $retiredAt,
            'updated_at' => $retiredAt,
            'revocation_reason' => $reason?->value,
            'principal_id' => null,
            'ceiling_principal_id' => null,
        ]);
    }

    private static function activePrincipals(): Builder
    {
        return Passport::token()->getConnection()->table('principals')->useWritePdo()
            ->whereNull('deactivated_at')
            ->where(static fn (Builder $window): Builder => $window->whereNull('expires_at')->orWhere('expires_at', '>', Date::now('UTC')));
    }
}
