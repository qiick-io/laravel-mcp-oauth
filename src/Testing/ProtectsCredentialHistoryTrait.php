<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Testing;

use Error;
use SensitiveParameter;
use SensitiveParameterValue;
use stdClass;
use TypeError;

/**
 * Preserves direct reads and writes to a fake's public history without exposing it through diagnostics.
 *
 * @internal
 *
 * @template Credential
 */
trait ProtectsCredentialHistoryTrait
{
    private SensitiveParameterValue $credentialHistory;

    private function initializeCredentialHistory(): void
    {
        unset($this->{self::CREDENTIAL_HISTORY_PROPERTY});
        $this->credentialHistory = new SensitiveParameterValue((object) ['entries' => []]);
    }

    public function __clone(): void
    {
        $this->credentialHistory = new SensitiveParameterValue(clone $this->history());
    }

    public function &__get(string $name): mixed
    {
        if ($name !== self::CREDENTIAL_HISTORY_PROPERTY) {
            trigger_error('Undefined property: '.self::class.'::$'.$name, E_USER_WARNING);
            $undefined = null;

            return $undefined;
        }

        $history = $this->history();

        if (! isset($history->entries)) {
            throw new Error('Credential history must be initialized before access.');
        }

        return $history->entries;
    }

    public function __set(string $name, #[SensitiveParameter] mixed $value): void
    {
        if ($name !== self::CREDENTIAL_HISTORY_PROPERTY || ! is_array($value)) {
            throw new TypeError('Credential history can only be assigned an array.');
        }

        /** @var list<Credential> $value */
        $this->history()->entries = $value;
    }

    public function __isset(string $name): bool
    {
        return $name === self::CREDENTIAL_HISTORY_PROPERTY && isset($this->history()->entries);
    }

    public function __unset(string $name): void
    {
        if ($name === self::CREDENTIAL_HISTORY_PROPERTY) {
            unset($this->history()->entries);
        }
    }

    /** @return stdClass&object{entries?: list<Credential>} */
    private function history(): stdClass
    {
        /** @var stdClass&object{entries?: list<Credential>} $history */
        $history = $this->credentialHistory->getValue();

        return $history;
    }
}
