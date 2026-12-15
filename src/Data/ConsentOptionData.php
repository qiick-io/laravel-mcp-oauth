<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Data;

use JsonSerializable;

/**
 * One grantable choice on the consent screen (scope, role or resource).
 *
 * @api
 */
final readonly class ConsentOptionData implements JsonSerializable
{
    public function __construct(
        public string $value,
        public string $label,
        public bool $isGrantable,
        public ?string $description = null,
        public bool $isSensitive = false,
    ) {}

    /** @return array{value: string, label: string, isGrantable: bool, description: ?string, isSensitive?: true} */
    public function jsonSerialize(): array
    {
        return [
            'value' => $this->value,
            'label' => $this->label,
            'isGrantable' => $this->isGrantable,
            'description' => $this->description,
            ...($this->isSensitive ? ['isSensitive' => true] : []),
        ];
    }
}
