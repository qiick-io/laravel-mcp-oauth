<?php

declare(strict_types=1);

/*
 * Fleet rule: a read of a collection that grows with user data is paged. The
 * export and erasure read every store a page of primary keys at a time; with a
 * page of one key, each store of the subject spans several pages.
 */

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
use Qiick\McpOAuth\Events\SubjectErasedEvent;
use Qiick\McpOAuth\Export\McpOAuthExporter;
use Qiick\McpOAuth\Internal\KeysetPages;
use Qiick\Standards\Erasure\Support\ErasureFixture;
use Qiick\Standards\Erasure\Support\ErasurePerson;

foreach (glob(__DIR__.'/Support/*.php') as $supportFile) {
    require_once $supportFile;
}

/** @return array{ErasurePerson, ErasurePerson} a subject with three rows in every store, and a bystander */
function pagedSubjectAndBystander(): array
{
    /** @var ErasureFixture $fixture */
    $fixture = require __DIR__.'/fixture.php';
    $subject = $fixture->makePerson();
    $bystander = $fixture->makePerson();

    // Organisation seeds get grant ids of their own; an unscoped run covers them all.
    foreach ([null, (string) Str::uuid(), (string) Str::uuid()] as $organisationId) {
        $fixture->seed($subject, $organisationId);
    }

    $fixture->seed($bystander, null);

    return [$subject, $bystander];
}

/**
 * Every statement that reads rows of a store itself, not a count or a lookup
 * of one row by key.
 *
 * @param  list<string>  $statements
 * @return list<string>
 */
function storeReads(array $statements, string $table): array
{
    return array_values(array_filter($statements, static function (string $sql) use ($table): bool {
        $from = strpos($sql, " from {$table} where");

        if (! str_starts_with($sql, 'select ') || $from === false || preg_match('/^select (count|exists)\(/', $sql) === 1) {
            return false;
        }

        // The statement's own table, outside every subquery, and not one row by key.
        $prefix = substr($sql, 0, $from);

        return substr_count($prefix, '(') === substr_count($prefix, ')') && preg_match('/ where [a-z_]+ = \? limit 1( for (update|share))?$/', $sql) !== 1;
    }));
}

/** @return list<string> */
function recordStatements(Closure $run): array
{
    $statements = [];
    DB::listen(static function (QueryExecuted $query) use (&$statements): void {
        $statements[] = str_replace(['`', '"'], '', strtolower($query->sql));
    });
    $run();

    return $statements;
}

/** Runs $then once, right after the first statement that matches $pattern. */
function afterFirst(string $pattern, Closure $then): void
{
    $isDone = false;
    DB::listen(static function (QueryExecuted $query) use ($pattern, $then, &$isDone): void {
        if (! $isDone && preg_match($pattern, str_replace(['`', '"'], '', strtolower($query->sql))) === 1) {
            $isDone = true;
            $then();
        }
    });
}

/** Copies one of the person's access tokens under an id that sorts after ('z') or before ('0') all of theirs. */
function laterAccessTokenOf(ErasurePerson $person, string $fill = 'z'): string
{
    $token = (array) DB::table('oauth_access_tokens')->where('user_id', $person->userId)->first();
    $token['id'] = $person->userPublicId.str_repeat($fill, 44);
    DB::table('oauth_access_tokens')->insert($token);

    return $token['id'];
}

it('exports the same rows a page of one key at a time, after one read of the keys', function (): void {
    [$subject] = pagedSubjectAndBystander();
    $exporter = app(McpOAuthExporter::class);
    $whole = $exporter->export($subject->userId, $subject->userPublicId, $subject->publicIds);

    app()->instance(KeysetPages::class, new KeysetPages(1));
    $paged = [];
    $statements = recordStatements(static function () use ($exporter, $subject, &$paged): void {
        $paged = $exporter->export($subject->userId, $subject->userPublicId, $subject->publicIds);
    });

    expect($paged)->toBe($whole);

    foreach ($paged as $table => $store) {
        $reads = storeReads($statements, $table);
        $pages = array_values(array_filter($reads, static fn (string $sql): bool => preg_match('/ where [a-z_]+ in \(\?\) order by [a-z_]+ asc$/', $sql) === 1));

        // One read of the keys, then one statement per key.
        expect(count($store['rows']))->toBeGreaterThan(1, $table)
            ->and($reads)->toHaveCount(count($store['rows']) + 1, $table)
            ->and($pages)->toHaveCount(count($store['rows']), $table);
    }
});

it('exports each store as it was when its keys were read, even when a row joins between pages', function (): void {
    [$subject] = pagedSubjectAndBystander();
    $exporter = app(McpOAuthExporter::class);
    $before = $exporter->export($subject->userId, $subject->userPublicId, $subject->publicIds);
    app()->instance(KeysetPages::class, new KeysetPages(1));
    afterFirst('/^select .* from oauth_access_tokens where id in \(\?\)/', static fn () => laterAccessTokenOf($subject));

    $export = $exporter->export($subject->userId, $subject->userPublicId, $subject->publicIds);

    expect($export['oauth_access_tokens']['rows'])->toBe($before['oauth_access_tokens']['rows'])
        ->and(DB::table('oauth_access_tokens')->where('user_id', $subject->userId)->count())->toBe(count($before['oauth_access_tokens']['rows']) + 1);
});

it('erases exactly the rows of the dry run, leaving the bystander', function (): void {
    [$subject, $bystander] = pagedSubjectAndBystander();
    $exporter = app(McpOAuthExporter::class);
    $eraser = app(McpOAuthEraser::class);
    $bystanderExport = $exporter->export($bystander->userId, $bystander->userPublicId, $bystander->publicIds);
    $planned = $eraser->erase(...$subject->arguments(McpOAuthEraser::DELETE, isDryRun: true));

    $report = $eraser->erase(...$subject->arguments(McpOAuthEraser::DELETE));

    expect($report->stores)->toBe($planned->stores)
        ->and($exporter->export($bystander->userId, $bystander->userPublicId, $bystander->publicIds))->toBe($bystanderExport);

    $left = $exporter->export($subject->userId, $subject->userPublicId, $subject->publicIds);

    foreach ($planned->stores as $table => $counts) {
        if (! str_contains($table, ':')) {
            // Consent evidence stays, unlinked from the person; everything else goes.
            expect($left[$table]['rows'])->toBe([], $table)
                ->and($counts['deleted'] + $counts['anonymised'])->toBeGreaterThan(1, $table);
        }
    }
});

it('erases a refresh token it attributed even when its access token goes before the refresh token is reached', function (): void {
    [$subject] = pagedSubjectAndBystander();
    $refreshTokenIds = DB::table('oauth_refresh_tokens')->whereIn('access_token_id', DB::table('oauth_access_tokens')->where('user_id', $subject->userId)->select('id'))->pluck('id')->all();
    app()->instance(KeysetPages::class, new KeysetPages(1));
    // Passport's purge removes the access token of the last refresh token meanwhile: it now names no one.
    afterFirst('/^select id from oauth_refresh_tokens where/', static function () use ($refreshTokenIds): void {
        $accessTokenId = DB::table('oauth_refresh_tokens')->where('id', max($refreshTokenIds))->value('access_token_id');
        DB::table('oauth_access_tokens')->where('id', $accessTokenId)->delete();
    });

    $report = app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE));

    expect(DB::table('oauth_refresh_tokens')->whereIn('id', $refreshTokenIds)->exists())->toBeFalse()
        ->and($report->stores['oauth_refresh_tokens']['deleted'])->toBe(count($refreshTokenIds));
});

it('reports the rows the straggler pass erases, in the result and the event', function (): void {
    [$subject] = pagedSubjectAndBystander();
    $planned = app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE, isDryRun: true));
    $events = [];
    Event::listen(SubjectErasedEvent::class, static function (SubjectErasedEvent $event) use (&$events): void {
        $events[] = $event;
    });
    app()->instance(KeysetPages::class, new KeysetPages(1));
    // A token committed after the first pass read the person's access tokens, sorting before all of
    // them so no later read of that pass could reach it: only the straggler pass sees it.
    $lateTokenId = null;
    $lateConsentId = '00000000-0000-7000-8000-000000000000';
    afterFirst('/^select id from oauth_access_tokens where/', static function () use ($subject, &$lateTokenId): void {
        $lateTokenId = laterAccessTokenOf($subject, '0');
    });
    // And a consent decision recorded after the first pass read the consent keys.
    afterFirst('/^select id from oauth_consent_records where/', static function () use ($subject, $lateConsentId): void {
        $consent = (array) DB::table('oauth_consent_records')->where('user_identifier', $subject->userId)->first();
        DB::table('oauth_consent_records')->insert([...$consent, 'id' => $lateConsentId]);
    });

    $report = app(McpOAuthEraser::class)->erase(...$subject->arguments(McpOAuthEraser::DELETE));
    $expected = $planned->stores['oauth_access_tokens']['deleted'] + 1;
    $plannedConsent = $planned->stores['oauth_consent_records'];

    expect(DB::table('oauth_access_tokens')->where('id', $lateTokenId)->exists())->toBeFalse()
        ->and($report->stores['oauth_access_tokens']['deleted'])->toBe($expected)
        ->and(DB::table('oauth_consent_records')->where('id', $lateConsentId)->value('user_identifier'))->toBeNull()
        ->and($report->stores['oauth_consent_records'])->toBe([...$plannedConsent, 'anonymised' => $plannedConsent['anonymised'] + 1, 'kept' => $plannedConsent['kept'] + 1])
        ->and($events[0]->report->dryRun)->toBeFalse()
        ->and($events)->toHaveCount(1)
        ->and($events[0]->report->stores)->toBe($report->stores);
});

it('reads the whole export in one repeatable-read snapshot it opens, and inherits a caller transaction', function (bool $isInCallerTransaction): void {
    [$subject] = pagedSubjectAndBystander();
    app()->instance(KeysetPages::class, new KeysetPages(1));
    $run = static fn () => app(McpOAuthExporter::class)->export($subject->userId, $subject->userPublicId, $subject->publicIds);

    $statements = recordStatements(static fn () => $isInCallerTransaction ? DB::transaction($run) : $run());
    $isolation = array_keys($statements, 'set transaction isolation level repeatable read', true);
    // SQLite transactions are serializable already; the others take the level once, first.
    $expected = ! $isInCallerTransaction && in_array(DB::connection()->getDriverName(), ['mysql', 'mariadb', 'pgsql'], true) ? [0] : [];

    expect($isolation)->toBe($expected);
})->with(['opened by the export' => false, 'inside a caller transaction' => true]);
