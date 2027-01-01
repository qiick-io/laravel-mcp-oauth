<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Exceptions;

use JsonSerializable;
use LogicException;
use RuntimeException;
use SensitiveParameter;
use Throwable;

/**
 * Keeps host-specific context and serialization hooks out of package-managed logging.
 *
 * @internal
 */
final class OAuthReportException extends RuntimeException implements JsonSerializable
{
    public function __construct(#[SensitiveParameter] Throwable $failure)
    {
        parent::__construct($failure->getMessage(), previous: $failure);

        $this->file = $failure->getFile();
        $this->line = $failure->getLine();
        $this->code = $failure->getCode();
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array
    {
        $chain = [];

        for ($cause = $this->getPrevious(); $cause !== null; $cause = $cause->getPrevious()) {
            $chain[] = [
                'class' => $cause::class,
                'message' => $cause->getMessage(),
                'code' => $cause->getCode(),
                'file' => $cause->getFile(),
                'line' => $cause->getLine(),
                'trace' => $cause->getTrace(),
            ];
        }

        return ['causes' => $chain];
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return $this->jsonSerialize();
    }

    public function __toString(): string
    {
        return $this->getMessage().' in '.$this->getFile().':'.$this->getLine();
    }

    /** @throws LogicException The original failure may retain host-specific context. */
    public function __serialize(): never
    {
        throw new LogicException('An OAuth failure report cannot be serialized.');
    }
}
