<?php

declare(strict_types=1);

use Qiick\McpOAuth\Internal\RefreshTokenPayloadData;

/** @return array{client_id: string, refresh_token_id: string, access_token_id: string, expire_time: int, scopes: list<string>, user_id: int|null} */
function refreshPayloadFixture(?int $userIdentifier = 42): array
{
    return [
        'client_id' => 'example-client',
        'refresh_token_id' => 'example-refresh-id',
        'access_token_id' => 'example-access-id',
        'expire_time' => 1_800_000_000,
        'scopes' => ['mcp:use'],
        'user_id' => $userIdentifier,
    ];
}

it('validates each field in the refresh payload independently', function (string $field, mixed $value): void {
    expect(RefreshTokenPayloadData::isValid([...refreshPayloadFixture(), $field => $value]))->toBeFalse();
})->with([
    'client id type' => ['client_id', 42],
    'refresh id type' => ['refresh_token_id', 42],
    'access id type' => ['access_token_id', 42],
    'expiry type' => ['expire_time', '1800000000'],
    'scope container type' => ['scopes', 'mcp:use'],
    'scope item type' => ['scopes', ['mcp:use', 42]],
    'scope list keys' => ['scopes', ['second' => 'mcp:use']],
    'user id type' => ['user_id', false],
]);

it('distinguishes an explicit nullable owner from a missing owner', function (): void {
    $payload = refreshPayloadFixture(null);
    expect(RefreshTokenPayloadData::isValid($payload))->toBeTrue();

    unset($payload['user_id']);
    expect(RefreshTokenPayloadData::isValid($payload))->toBeFalse();
});

it('refuses non-array values even when they expose refresh payload fields', function (): void {
    expect(RefreshTokenPayloadData::isValid(new ArrayObject(refreshPayloadFixture())))->toBeFalse();
});
