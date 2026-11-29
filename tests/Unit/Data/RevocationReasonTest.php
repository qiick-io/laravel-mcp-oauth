<?php

declare(strict_types=1);

use Qiick\McpOAuth\Enums\RevocationReasonEnum;

it('exposes the design wire values', function (): void {
    expect(RevocationReasonEnum::User->value)->toBe('user')
        ->and(RevocationReasonEnum::Admin->value)->toBe('admin')
        ->and(RevocationReasonEnum::Reuse->value)->toBe('reuse')
        ->and(RevocationReasonEnum::Reconsent->value)->toBe('reconsent')
        ->and(RevocationReasonEnum::Owner->value)->toBe('owner');
});
