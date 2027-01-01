<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Error;
use Exception;
use Illuminate\Database\QueryException;
use JsonSerializable;
use PDOException;
use Qiick\McpOAuth\Exceptions\OAuthReportException;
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
     * Redact failures handed off for reporting after recovery has been chosen.
     * Keep the original objects so driver errors and host exception state remain usable.
     */
    public static function forReporting(string $stage, #[SensitiveParameter] Throwable $failure): Throwable
    {
        $requiresEnvelope = method_exists($failure, 'context') || method_exists($failure, 'report');

        for ($cause = $failure; $cause !== null; $cause = $cause->getPrevious()) {
            self::redact($stage, $cause);
            // Monolog calls jsonSerialize() on exceptions, including previous causes.
            $requiresEnvelope = $requiresEnvelope || $cause instanceof JsonSerializable;
        }

        return $requiresEnvelope ? new OAuthReportException($failure) : $failure;
    }

    private static function redact(string $stage, #[SensitiveParameter] Throwable $failure): void
    {
        $base = $failure instanceof Error ? Error::class : Exception::class;

        foreach ([
            'message' => 'MCP OAuth '.$stage.' failed ('.$failure::class.').',
            'trace' => array_map(static fn (#[SensitiveParameter] array $frame): array => array_intersect_key(
                $frame, ['file' => true, 'line' => true, 'function' => true, 'class' => true, 'type' => true],
            ), $failure->getTrace()),
        ] as $property => $value) {
            (new ReflectionProperty($base, $property))->setValue($failure, $value);
        }

        if ($failure instanceof PDOException) {
            $failure->errorInfo = null;
        }

        if ($failure instanceof QueryException) {
            $queryClass = new ReflectionClass(QueryException::class);

            // Older Laravel 12 releases do not store connection details.
            foreach (array_intersect_key([
                'sql' => '[redacted]',
                'bindings' => [],
                'connectionDetails' => [],
            ], $queryClass->getDefaultProperties()) as $property => $value) {
                $queryClass->getProperty($property)->setValue($failure, $value);
            }
        }
    }
}
