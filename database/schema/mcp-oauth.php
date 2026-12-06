<?php

declare(strict_types=1);

// The live contract is independent of historical migrations so deploys can
// detect drift. Products may add their own columns and indexes.
return [
    'oauth_client_metadata' => [
        'required' => [
            'id', 'client_id', 'registration_source', 'require_pushed_authorization_requests',
            'dpop_bound_access_tokens', 'has_per_install_grants', 'schema_version', 'created_at', 'updated_at',
        ],
        'nullable' => [
            'organisation_id', 'spec_revision', 'application_type', 'client_uri', 'logo_uri', 'tos_uri',
            'policy_uri', 'contacts', 'software_id', 'software_version', 'software_statement',
            'token_endpoint_auth_method', 'jwks_uri', 'jwks', 'client_id_issued_at', 'first_authorized_at',
            'client_secret_expires_at', 'metadata_document_url', 'metadata_document_url_digest',
            'metadata_document', 'metadata_document_etag', 'metadata_document_fetched_at',
            'metadata_document_expires_at', 'metadata_document_status', 'metadata_document_error',
            'revoked_at', 'revocation_reason', 'retention_until', 'metadata',
        ],
        'primary' => ['id'],
        'unique' => [['client_id'], ['metadata_document_url_digest']],
        'indexes' => [['organisation_id'], ['registration_source'], ['metadata_document_expires_at'], ['revoked_at'], ['retention_until']],
    ],
    'oauth_grant_bindings' => [
        'required' => ['grant_id', 'client_id', 'user_identifier', 'passport_binding_key', 'ceiling_version', 'created_at', 'schema_version'],
        'nullable' => ['organisation_id', 'principal_id', 'ceiling_principal_id', 'revoked_at', 'expires_at', 'updated_at', 'metadata', 'revocation_reason'],
        'primary' => ['grant_id'],
        'unique' => [['passport_binding_key'], ['ceiling_principal_id']],
        'indexes' => [
            ['user_identifier'], ['principal_id'], ['client_id', 'principal_id', 'revoked_at'],
            ['organisation_id', 'user_identifier'], ['revoked_at'], ['expires_at'],
        ],
    ],
    'oauth_auth_code_exchanges' => [
        'required' => ['auth_code_id', 'grant_id', 'schema_version', 'created_at'],
        'nullable' => ['expires_at', 'user_identifier', 'organisation_id', 'metadata'],
        'primary' => ['auth_code_id'],
        'unique' => [],
        'indexes' => [['grant_id'], ['expires_at'], ['user_identifier'], ['organisation_id', 'user_identifier'], ['created_at']],
    ],
    'oauth_blocked_redirect_hosts' => [
        'required' => ['id', 'public_id', 'host', 'match_mode', 'schema_version', 'created_at', 'updated_at'],
        'nullable' => ['host_original', 'reason', 'expires_at', 'metadata', 'created_by'],
        'primary' => ['id'],
        'unique' => [['public_id'], ['host']],
        'indexes' => [['expires_at'], ['created_by']],
    ],
    'oauth_consent_records' => [
        'required' => ['id', 'client_id', 'decision', 'requested_scopes', 'all_resources', 'schema_version', 'created_at'],
        'nullable' => [
            'user_identifier', 'grant_id', 'organisation_id', 'principal_id', 'redirect_uri', 'redirect_host',
            'resource', 'resource_scopes', 'granted_scopes', 'role', 'resources', 'attributes',
            'consent_version', 'locale', 'ip_address', 'user_agent', 'correlation_id', 'retention_until', 'metadata',
        ],
        'primary' => ['id'],
        'unique' => [],
        'indexes' => [['client_id'], ['user_identifier'], ['grant_id'], ['principal_id'], ['organisation_id', 'user_identifier'], ['retention_until'], ['created_at']],
    ],
];
