<?php

declare(strict_types=1);

use Qiick\McpOAuth\Exceptions\MissingPassportKeysException;

it('points operators to the key source check', function (): void {
    $exception = MissingPassportKeysException::make();

    expect($exception->getMessage())->toContain('php artisan mcp-oauth:check');
});
