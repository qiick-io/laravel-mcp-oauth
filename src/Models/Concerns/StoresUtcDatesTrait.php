<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Models\Concerns;

use Carbon\CarbonInterface;
use DateTimeInterface;
use Illuminate\Support\Facades\Date;
use InvalidArgumentException;

/**
 * Package dateTime columns have no zone marker, so both writes and reads use UTC.
 *
 * @internal
 */
trait StoresUtcDatesTrait
{
    public function freshTimestamp(): CarbonInterface
    {
        return Date::now('UTC');
    }

    protected function asDateTime($value)
    {
        if ($value instanceof DateTimeInterface) {
            return Date::instance($value)->copy()->utc();
        }

        if (is_numeric($value)) {
            return Date::createFromTimestamp($value, 'UTC');
        }

        if (is_string($value)) {
            return Date::parse($value, 'UTC')->utc();
        }

        throw new InvalidArgumentException('An OAuth date must be a date string, timestamp or date object.');
    }
}
