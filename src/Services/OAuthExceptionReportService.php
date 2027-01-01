<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Error;
use Exception;
use Illuminate\Database\QueryException;
use ReflectionClass;
use ReflectionProperty;
use SensitiveParameter;
use Throwable;

/**
 * Preserves class-based host reporting and error grouping when OAuth failure data may contain credentials.
 *
 * @internal
 */
final class OAuthExceptionReportService
{
    /**
     * The original remains available for control flow. A report contains the
     * origin, code and cause chain, with untrusted messages and arguments removed.
     *
     * @template Failure of Throwable
     *
     * @param  Failure  $failure
     * @return Failure
     */
    public static function forReporting(string $stage, #[SensitiveParameter] Throwable $failure): Throwable
    {
        $report = (new ReflectionClass($failure))->newInstanceWithoutConstructor();
        $previous = $failure->getPrevious();
        $base = $failure instanceof Error ? Error::class : Exception::class;

        foreach ([
            'message' => 'MCP OAuth '.$stage.' failed ('.$failure::class.').',
            'code' => $failure->getCode(),
            'file' => $failure->getFile(),
            'line' => $failure->getLine(),
            'trace' => array_map(static fn (#[SensitiveParameter] array $frame): array => array_intersect_key(
                $frame, ['file' => true, 'line' => true, 'function' => true, 'class' => true, 'type' => true],
            ), $failure->getTrace()),
            'previous' => $previous === null ? null : self::forReporting($stage, $previous),
        ] as $property => $value) {
            (new ReflectionProperty($base, $property))->setValue($report, $value);
        }

        if ($failure instanceof QueryException) {
            // Host report handlers can still call the query accessors.
            (new ReflectionProperty(QueryException::class, 'connectionName'))->setValue($report, $failure->getConnectionName());
            (new ReflectionProperty(QueryException::class, 'sql'))->setValue($report, '[redacted]');
            (new ReflectionProperty(QueryException::class, 'bindings'))->setValue($report, []);
        }

        return $report;
    }
}
