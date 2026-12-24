<?php

declare(strict_types=1);

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Qiick\McpOAuth\Actions\BlockRedirectHostAction;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\Tests\Support\AuthorizeFlowTestCase;

uses(AuthorizeFlowTestCase::class);

/**
 * Blocking a host walks every active client. Each one reloaded the whole
 * blocked-host table: 7,400 active clients took 14 s for one exact host,
 * and 90,000 ended in PHP's 60 s limit with a 500 after the row was written.
 */
it('reads the blocked hosts once while sweeping the clients of a new host block', function (): void {
    foreach (range(1, 25) as $index) {
        $this->createClient(["https://app{$index}.example/callback"]);
    }

    $blockedHostReads = 0;
    DB::listen(static function (QueryExecuted $query) use (&$blockedHostReads): void {
        if (preg_match('/^select .?host.?, .?match_mode.? from .?oauth_blocked_redirect_hosts/', $query->sql) === 1) {
            $blockedHostReads++;
        }
    });

    app(BlockRedirectHostAction::class)->execute('unrelated.example', null, isSubdomainMatched: false);

    expect($blockedHostReads)->toBeLessThanOrEqual(1);
});

it('keeps a client whose host block was lifted while the sweep ran', function (): void {
    $client = $this->createClient(['https://app.example/callback']);
    DB::listen(static function (QueryExecuted $query): void {
        if (preg_match('/^select .* from .?oauth_clients/', $query->sql) === 1) {
            OAuthBlockedRedirectHost::query()->delete();
        }
    });

    app(BlockRedirectHostAction::class)->execute('app.example', null, isSubdomainMatched: false);

    expect($client->refresh()->getAttribute('revoked'))->toBeFalse();
});
