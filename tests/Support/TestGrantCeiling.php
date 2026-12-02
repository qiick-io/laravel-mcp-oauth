<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Tests\Support;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Laravel\Passport\Passport;
use Qiick\McpOAuth\Contracts\GrantCeilingContract;
use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Data\GrantRecordData;
use Qiick\McpOAuth\Services\GrantBindingsService;

/** Supplies the Access columns read by the package and provisions fixtures through the real binding path. */
final class TestGrantCeiling implements GrantCeilingContract
{
    public ?string $denialOrganisationId = null;

    public ?string $ceilingOwnerOverride = null;

    public static function createSchema(): void
    {
        $schema = Passport::token()->getConnection()->getSchemaBuilder();
        $schema->create('principals', static function (Blueprint $table): void {
            $table->uuid('id')->primary();
            $table->string('type');
            $table->unsignedBigInteger('user_id')->nullable();
            $table->uuid('organisation_id')->nullable();
            $table->uuid('owner_principal_id')->nullable();
            $table->dateTime('deactivated_at')->nullable();
            $table->dateTime('expires_at')->nullable();
        });
        $schema->create('resource_grants', static function (Blueprint $table): void {
            $table->id();
            $table->uuid('principal_id');
            $table->string('subject_kind');
            $table->uuid('organisation_id')->nullable();
            $table->string('effect');
            $table->dateTime('starts_at')->nullable();
            $table->dateTime('expires_at')->nullable();
            $table->dateTime('revoked_at')->nullable();
        });
    }

    public static function owner(string $userIdentifier, ?string $organisationId = null): string
    {
        $attributes = ['user_id' => $userIdentifier, 'organisation_id' => $organisationId, 'type' => 'user'];
        $principals = Passport::token()->getConnection()->table('principals');
        $principalId = (clone $principals)->where($attributes)->value('id');

        if (is_string($principalId)) {
            return $principalId;
        }

        $principalId = (string) Str::uuid7();
        $principals->insert(['id' => $principalId, ...$attributes]);

        return $principalId;
    }

    public static function ceiling(string $principalId, ?string $organisationId): string
    {
        $ceilingPrincipalId = (string) Str::uuid7();
        $connection = Passport::token()->getConnection();
        $connection->table('principals')->insert([
            'id' => $ceilingPrincipalId,
            'type' => 'ceiling',
            'organisation_id' => $organisationId,
            'owner_principal_id' => $principalId,
        ]);
        $connection->table('resource_grants')->insert([
            'principal_id' => $ceilingPrincipalId,
            'subject_kind' => 'principal',
            'organisation_id' => $organisationId,
            'effect' => 'allow',
        ]);

        return $ceilingPrincipalId;
    }

    public function issue(ConsentDecisionData $decision, string $principalId): string
    {
        return self::ceiling($this->ceilingOwnerOverride ?? $principalId, $decision->organisationId);
    }

    public function organisationForDenial(Request $request, Authenticatable $user): ?string
    {
        return $this->denialOrganisationId;
    }

    public static function seedGrant(GrantRecordData $grant): void
    {
        $bindings = GrantBindingsService::query();

        if ((clone $bindings)->where('grant_id', $grant->id)->exists()) {
            return;
        }

        $organisationId = $grant->installation?->organisationId;
        $principalId = self::owner($grant->userIdentifier, $organisationId);
        $bindings->insert([
            'grant_id' => $grant->id,
            'client_id' => $grant->clientId,
            'user_identifier' => $grant->userIdentifier,
            'passport_binding_key' => $grant->id,
            'organisation_id' => $organisationId,
            'principal_id' => $principalId,
            'ceiling_principal_id' => self::ceiling($principalId, $organisationId),
            'created_at' => now('UTC'),
        ]);
    }
}
