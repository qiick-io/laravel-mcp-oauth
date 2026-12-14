<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use Illuminate\Contracts\Auth\Authenticatable;
use LogicException;
use RuntimeException;

/**
 * The user identifier Passport writes on auth codes and tokens
 * (`Bridge\User` = the auth identifier), as the string GrantStoreContract,
 * ConsentDecisionData and consent records use.
 *
 * @internal
 */
final class PassportUserIdentifier
{
    /** Keeps the existing JWT subject stable and separates it from other HMACs of the app key. */
    private const string SUBJECT_CONTEXT = 'mcp-oauth:access-token-subject:';

    /**
     * @throws LogicException when the auth identifier is neither a string nor an int
     */
    public static function of(Authenticatable $user): string
    {
        $authIdentifier = $user->getAuthIdentifier();

        if (is_int($authIdentifier) || is_string($authIdentifier)) {
            return (string) $authIdentifier;
        }

        throw new LogicException('The user auth identifier must be a string or an integer.');
    }

    /** The public identifier used for JWT subjects and OAuth event subjects and actors. */
    public static function pseudonym(string $userIdentifier): string
    {
        $appKey = config('app.key');

        if (! is_string($appKey) || $appKey === '') {
            throw new RuntimeException('An MCP OAuth user pseudonym needs the application key.');
        }

        return hash_hmac('sha256', self::SUBJECT_CONTEXT.$userIdentifier, $appKey);
    }
}
