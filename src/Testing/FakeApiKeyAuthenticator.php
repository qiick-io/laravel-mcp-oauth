<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Testing;

use Illuminate\Http\Request;
use Qiick\McpOAuth\Contracts\ApiKeyAuthenticatorContract;
use SensitiveParameter;
use SensitiveParameterValue;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * In-memory {@see ApiKeyAuthenticatorContract} for package tests and product fakes: a key has
 * the shape `ak_…`, and only the keys it was given authenticate. A forbidden
 * key is the product's 403, any other key its 401.
 *
 * @api
 */
final class FakeApiKeyAuthenticator implements ApiKeyAuthenticatorContract
{
    /** @use ProtectsCredentialHistoryTrait<string> */
    use ProtectsCredentialHistoryTrait;

    private const string CREDENTIAL_HISTORY_PROPERTY = 'authenticatedBearers';

    /** @var list<string> the bearers authenticate() was asked about, oldest first */
    public array $authenticatedBearers;

    private readonly SensitiveParameterValue $validApiKeys;

    private readonly SensitiveParameterValue $forbiddenApiKeys;

    /**
     * @param  list<string>  $validApiKeys
     * @param  list<string>  $forbiddenApiKeys  known keys the product refuses with 403
     */
    public function __construct(
        #[SensitiveParameter] array $validApiKeys = [],
        #[SensitiveParameter] array $forbiddenApiKeys = [],
    ) {
        $this->initializeCredentialHistory();
        $this->validApiKeys = new SensitiveParameterValue($validApiKeys);
        $this->forbiddenApiKeys = new SensitiveParameterValue($forbiddenApiKeys);
    }

    public function isApiKeyShaped(#[SensitiveParameter] string $bearer): bool
    {
        return str_starts_with($bearer, 'ak_');
    }

    public function authenticate(#[SensitiveParameter] Request $request, #[SensitiveParameter] string $bearer): object
    {
        $this->authenticatedBearers[] = $bearer;

        /** @var list<string> $forbiddenApiKeys */
        $forbiddenApiKeys = $this->forbiddenApiKeys->getValue();

        if (in_array($bearer, $forbiddenApiKeys, true)) {
            throw new HttpException(403, 'This API key may not use MCP.');
        }

        /** @var list<string> $validApiKeys */
        $validApiKeys = $this->validApiKeys->getValue();

        if (! in_array($bearer, $validApiKeys, true)) {
            throw new HttpException(401, 'Unknown API key.');
        }

        return (object) ['apiKey' => $bearer];
    }
}
