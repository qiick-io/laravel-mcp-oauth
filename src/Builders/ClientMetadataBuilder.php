<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Builders;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Str;
use LogicException;
use Qiick\McpOAuth\Models\OAuthClientMetadata;

/** Routes model updates of client ownership through the transaction that retires the old credentials.
 *
 * @extends Builder<OAuthClientMetadata>
 *
 * @internal
 */
final class ClientMetadataBuilder extends Builder
{
    /** @param array<string, mixed> $values */
    public function update(array $values): int
    {
        foreach (array_keys($values) as $column) {
            self::guardOwnershipColumn($column);
        }

        return parent::update($values);
    }

    /**
     * @param  array<int|string, array<string, mixed>|scalar|object|null>  $values
     * @param  string|list<string>  $uniqueBy
     * @param  array<array-key, mixed>|null  $update
     */
    public function upsert(array $values, $uniqueBy, $update = null): int
    {
        $firstRecord = reset($values);

        foreach ($update ?? (is_array($firstRecord) ? $firstRecord : $values) as $key => $value) {
            self::guardOwnershipColumn(is_string($key) ? $key : $value);
        }

        return parent::upsert($values, $uniqueBy, $update);
    }

    private static function guardOwnershipColumn(mixed $column): void
    {
        if (is_string($column) && strtolower(Str::afterLast($column, '.')) === 'organisation_id') {
            throw new LogicException('Use ReassignClientOrganisationAction to change the OAuth client organisation.');
        }
    }
}
