<?php

declare(strict_types=1);

use Qiick\McpOAuth\Http\Middleware\McpChallengeMiddleware;

it('keeps a challenge value on one header line', function (): void {
    $challenge = McpChallengeMiddleware::challenge([
        'error' => 'invalid_token',
        'error_description' => "Denied\r\nSet-Cookie: session=1\0\"quoted\\",
    ]);

    expect($challenge)->toBe('Bearer realm="mcp", error="invalid_token", error_description="Denied  Set-Cookie: session=1 \'quoted\'"');
});
