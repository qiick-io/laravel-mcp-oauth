<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Bridge;

use Lcobucci\JWT\Signer\Key;
use SensitiveParameter;
use SensitiveParameterValue;

/**
 * Keeps the key opaque when JWT signing code retains it in a trace.
 *
 * @internal
 */
final readonly class ProtectedJwtSigningKey implements Key
{
    private SensitiveParameterValue $key;

    public function __construct(#[SensitiveParameter] Key $key)
    {
        $this->key = new SensitiveParameterValue($key);
    }

    /** @return non-empty-string */
    public function contents(): string
    {
        return $this->key()->contents();
    }

    public function passphrase(): string
    {
        return $this->key()->passphrase();
    }

    private function key(): Key
    {
        /** @var Key $key */
        $key = $this->key->getValue();

        return $key;
    }
}
