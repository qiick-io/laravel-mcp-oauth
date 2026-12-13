<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Services\PendingAuthorizationRequestService;
use Qiick\McpOAuth\Tests\Support\TestGrantCeiling;
use Qiick\McpOAuth\Tests\Support\TestUser;
use Qiick\Standards\Erasure\Support\ErasureFixture;
use Qiick\Standards\Erasure\Support\ErasurePerson;

/**
 * Inventory of the MCP OAuth tables and the Passport tables they use.
 * Client registrations describe shared applications. Session data belongs to
 * the product. The only Laravel cache writes are shared per-IP or per-client
 * rate-limit counters with a 60-second TTL, independent of the signed-in user.
 */
return new class implements ErasureFixture
{
    public function packageName(): string
    {
        return 'qiick/laravel-mcp-oauth';
    }

    public function eraserClass(): string
    {
        return McpOAuthEraser::class;
    }

    public function connectionName(): ?string
    {
        return null;
    }

    public function tables(): array
    {
        return [
            // The Access fixtures supply FK targets. Access owns their privacy lifecycle.
            'principals' => array_fill_keys(['id', 'type', 'user_id', 'organisation_id', 'owner_principal_id', 'deactivated_at', 'expires_at'], 'other'),
            'resource_grants' => array_fill_keys(['id', 'principal_id', 'subject_kind', 'organisation_id', 'effect', 'approved_choices', 'starts_at', 'expires_at', 'revoked_at'], 'other'),
            // The issuer's shared signing keys are infrastructure secrets without a user association.
            'oauth_signing_keys' => array_fill_keys(['id', 'revision', 'ciphertext'], 'other'),
            // SHA-256 digests only, never the user key: the run turns the person's row into a
            // tombstone under another digest, which refuses late pending consent writes.
            'oauth_pending_authorization_subjects' => array_fill_keys(['subject_digest', 'created_at'], 'other'),
            // A revoke in flight, or one a later run completes. A row without a grant is a client's lock.
            'oauth_pending_revocations' => [
                ...array_fill_keys(['id', 'client_id', 'reason', 'leased_until', 'created_at'], 'other'),
                ...array_fill_keys(['grant_id', 'user_identifier'], 'personal'),
            ],
            'oauth_grant_bindings' => [
                ...array_fill_keys(['client_id', 'organisation_id', 'ceiling_version', 'created_at', 'updated_at', 'schema_version', 'revocation_reason', 'revoked_at', 'expires_at', 'principal_id', 'ceiling_principal_id', 'metadata'], 'other'),
                ...array_fill_keys(['grant_id', 'user_identifier', 'passport_binding_key'], 'personal'),
            ],
            'oauth_client_metadata' => array_fill_keys([
                'id', 'client_id', 'organisation_id', 'registration_source', 'spec_revision', 'application_type', 'client_uri',
                'logo_uri', 'tos_uri', 'policy_uri', 'contacts', 'software_id', 'software_version', 'software_statement',
                'token_endpoint_auth_method', 'jwks_uri', 'jwks', 'client_id_issued_at', 'first_authorized_at',
                'client_secret_expires_at',
                'metadata_document_url', 'metadata_document_url_digest', 'metadata_document',
                'metadata_document_etag', 'metadata_document_fetched_at', 'metadata_document_expires_at',
                'metadata_document_status', 'metadata_document_error', 'require_pushed_authorization_requests',
                'dpop_bound_access_tokens', 'has_per_install_grants', 'revoked_at', 'revocation_reason', 'retention_until', 'metadata',
                'schema_version', 'created_at', 'updated_at',
            ], 'other'),
            'oauth_clients' => array_fill_keys([
                'id', 'owner_type', 'owner_id', 'name', 'secret', 'provider', 'redirect_uris', 'grant_types',
                'revoked', 'created_at', 'updated_at',
            ], 'other'),
            'oauth_consent_records' => [
                ...array_fill_keys(['id', 'client_id', 'organisation_id', 'decision', 'all_resources', 'retention_until', 'schema_version', 'created_at'], 'other'),
                ...array_fill_keys([
                    'user_identifier', 'grant_id', 'principal_id', 'redirect_uri', 'redirect_host', 'client_name', 'metadata_document_host', 'resource', 'resource_scopes', 'requested_scopes',
                    'granted_scopes', 'role', 'resources', 'attributes', 'consent_version', 'locale', 'ip_address',
                    'user_agent', 'correlation_id', 'metadata',
                ], 'personal'),
            ],
            'oauth_blocked_redirect_hosts' => [
                ...array_fill_keys(['id', 'public_id', 'host', 'host_original', 'match_mode', 'expires_at', 'schema_version', 'created_at', 'updated_at'], 'other'),
                ...array_fill_keys(['created_by', 'reason', 'metadata'], 'personal'),
            ],
            'oauth_auth_codes' => [
                ...array_fill_keys(['client_id', 'revoked', 'expires_at'], 'other'),
                ...array_fill_keys(['id', 'user_id', 'scopes'], 'personal'),
            ],
            'oauth_auth_code_exchanges' => [
                ...array_fill_keys(['schema_version', 'created_at', 'expires_at', 'organisation_id'], 'other'),
                ...array_fill_keys(['auth_code_id', 'grant_id', 'user_identifier', 'metadata'], 'personal'),
            ],
            'oauth_access_tokens' => [
                ...array_fill_keys(['client_id', 'revoked', 'created_at', 'updated_at', 'expires_at'], 'other'),
                ...array_fill_keys(['id', 'user_id', 'name', 'scopes', 'grant_binding_id', 'audience'], 'personal'),
            ],
            'oauth_refresh_tokens' => [
                ...array_fill_keys(['revoked', 'expires_at'], 'other'),
                ...array_fill_keys(['id', 'access_token_id'], 'personal'),
            ],
        ];
    }

    public function makePerson(): ErasurePerson
    {
        $userId = ((int) TestUser::query()->max('id')) + 1_000_001;
        TestUser::withoutEvents(static fn () => TestUser::query()->create(['id' => $userId]));

        return ErasurePerson::fresh((string) $userId);
    }

    public function seed(ErasurePerson $person, ?string $organisationId): void
    {
        [$email, $username, $displayName] = $person->identifiers;
        [$ipAddress, $userAgent] = $person->otherPersonalValues;
        $grantId = $organisationId === null ? $person->publicIds[1] : (string) Str::uuid();
        // The FKs refer to synthetic Access rows without the subject's data.
        // Runtime owner validation is exercised through the OAuth flow tests.
        $principalId = (string) Str::uuid();
        DB::table('principals')->insert(['id' => $principalId, 'type' => 'user', 'organisation_id' => $organisationId]);
        $ceilingPrincipalId = TestGrantCeiling::ceiling($principalId, $organisationId);
        $clientId = (string) Str::uuid();
        $authCodeId = Str::random(80);
        $accessTokenId = $person->userPublicId.Str::random(44);
        $personalScopes = json_encode([$username], JSON_THROW_ON_ERROR);

        DB::table('oauth_clients')->insert([
            'id' => $clientId,
            'name' => 'Shared client',
            'redirect_uris' => '["https://client.example.test/callback"]',
            'grant_types' => '["authorization_code","refresh_token"]',
            'revoked' => false,
        ]);
        DB::table('oauth_client_metadata')->insert([
            'id' => (string) Str::uuid(),
            'client_id' => $clientId,
            'registration_source' => 'admin',
            'created_at' => now('UTC'),
            'updated_at' => now('UTC'),
        ]);
        DB::table('oauth_consent_records')->insert([
            'id' => (string) Str::uuid(),
            'client_id' => $clientId,
            'user_identifier' => $person->userId,
            'grant_id' => $grantId,
            'principal_id' => (string) Str::uuid(),
            'organisation_id' => $organisationId,
            'decision' => 'approved',
            'redirect_uri' => 'https://client.example.test/callback?login_hint='.rawurlencode($email),
            'redirect_host' => "{$username}.example.test",
            'client_name' => "{$displayName}'s laptop",
            'metadata_document_host' => "{$username}.example.test",
            'resource' => "https://example.test/{$username}",
            'resource_scopes' => json_encode(["https://example.test/{$username}" => 'mcp:use'], JSON_THROW_ON_ERROR),
            'requested_scopes' => $personalScopes,
            'granted_scopes' => $personalScopes,
            'role' => $username,
            'resources' => $personalScopes,
            'all_resources' => true,
            'attributes' => json_encode(['name' => $displayName], JSON_THROW_ON_ERROR),
            'consent_version' => Str::random(10),
            'locale' => 'en-GB',
            'ip_address' => $ipAddress,
            'user_agent' => $userAgent,
            'correlation_id' => (string) Str::uuid(),
            'metadata' => json_encode(['email' => $email], JSON_THROW_ON_ERROR),
            'created_at' => now('UTC'),
        ]);
        DB::table('oauth_blocked_redirect_hosts')->insert([
            'public_id' => (string) Str::uuid(),
            'host' => Str::lower(Str::random(10)).'.example.test',
            'created_by' => $person->userId,
            'reason' => "Reported by {$displayName}",
            'metadata' => json_encode(['email' => $email], JSON_THROW_ON_ERROR),
            'created_at' => now('UTC'),
            'updated_at' => now('UTC'),
        ]);
        DB::table('oauth_auth_codes')->insert([
            'id' => $authCodeId,
            'user_id' => $person->userId,
            'client_id' => $clientId,
            'scopes' => $personalScopes,
            'revoked' => true,
        ]);
        DB::table('oauth_auth_code_exchanges')->insert([
            'auth_code_id' => $authCodeId,
            'grant_id' => $grantId,
            'user_identifier' => $person->userId,
            'organisation_id' => $organisationId,
            'metadata' => json_encode(['email' => $email], JSON_THROW_ON_ERROR),
            'created_at' => now('UTC'),
        ]);
        DB::table('oauth_access_tokens')->insert([
            'id' => $accessTokenId,
            'user_id' => $person->userId,
            'client_id' => $clientId,
            'name' => $displayName,
            'scopes' => $personalScopes,
            'revoked' => false,
            'grant_binding_id' => $grantId,
            'audience' => "https://example.test/{$username}",
        ]);
        DB::table('oauth_grant_bindings')->insert([
            'grant_id' => $grantId,
            'client_id' => $clientId,
            'user_identifier' => $person->userId,
            'passport_binding_key' => $grantId,
            'organisation_id' => $organisationId,
            'principal_id' => $principalId,
            'ceiling_principal_id' => $ceilingPrincipalId,
            'created_at' => now('UTC'),
        ]);
        DB::table('oauth_pending_revocations')->insert([
            'id' => (string) Str::uuid7(),
            'client_id' => $clientId,
            'grant_id' => $grantId,
            'user_identifier' => $person->userId,
            'reason' => 'user',
            'leased_until' => now('UTC'),
            'created_at' => now('UTC'),
        ]);
        DB::table('oauth_refresh_tokens')->insert([
            'id' => Str::random(80),
            'access_token_id' => $accessTokenId,
            'revoked' => false,
        ]);
        // A pending consent request, encrypted as the consent page caches it.
        Cache::add(PendingAuthorizationRequestService::pendingKey($person->userId), Crypt::encryptString('{}'), 3600);
        // The row a consent page writes for the person; the run turns it into a tombstone.
        PendingAuthorizationRequestService::subjects()->insertOrIgnore(['subject_digest' => PendingAuthorizationRequestService::subjectDigest($person->userId), 'created_at' => now('UTC')]);
    }

    public function retainedCleartextColumns(): array
    {
        return [];
    }

    public function diskPaths(ErasurePerson $person): array
    {
        return [];
    }

    public function additionalConnections(): array
    {
        return [];
    }

    public function supportsOrganisationScope(): bool
    {
        return true;
    }

    public function organisationScopedTables(): array
    {
        return ['oauth_consent_records', 'oauth_auth_code_exchanges', 'oauth_grant_bindings', 'oauth_pending_revocations', 'oauth_auth_codes', 'oauth_access_tokens', 'oauth_refresh_tokens'];
    }

    public function cacheKeys(ErasurePerson $person): array
    {
        return [(string) config('cache.default') => [PendingAuthorizationRequestService::pendingKey($person->userId)]];
    }

    public function call(Closure $erase): object
    {
        return $erase();
    }
};
