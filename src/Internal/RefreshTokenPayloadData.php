<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

use SensitiveParameter;

/** Validates the credential type and fields before passing the payload to League. @internal */
final class RefreshTokenPayloadData
{
    /**
     * @phpstan-assert-if-true array{client_id: string, refresh_token_id: string, access_token_id: string, expire_time: int, scopes: list<string>, user_id: int|string|null} $payload
     */
    public static function isValid(#[SensitiveParameter] mixed $payload): bool
    {
        if (! is_array($payload) || ! is_string($payload['client_id'] ?? null)
            || ! is_string($payload['refresh_token_id'] ?? null) || ! is_string($payload['access_token_id'] ?? null)
            || ! is_int($payload['expire_time'] ?? null) || ! is_array($payload['scopes'] ?? null)
            || ! array_is_list($payload['scopes']) || ! array_key_exists('user_id', $payload)
            || ($payload['user_id'] !== null && ! is_int($payload['user_id']) && ! is_string($payload['user_id']))) {
            return false;
        }

        return array_all($payload['scopes'], static fn (mixed $scope): bool => is_string($scope));
    }
}
