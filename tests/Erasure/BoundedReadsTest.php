<?php

declare(strict_types=1);

/*
 * Fleet rule: a read of a collection that grows with user data is paged. The
 * export and erasure read every store a page of primary keys at a time; with a
 * page of one key, each store of the subject spans several pages.
 */

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\McpOAuth\Erasure\McpOAuthEraser;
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

it('exports the same rows a page of one key at a time, with no statement reading a whole store', function (): void {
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
        expect(count($store['rows']))->toBeGreaterThan(1, $table)
            ->and(storeReads($statements, $table))->toHaveCount(count($store['rows']) + 1, $table)
            ->each->toEndWith(' limit 1');
    }
});

it('erases exactly the rows of a whole-set read a page of one key at a time, leaving the bystander', function (): void {
    [$subject, $bystander] = pagedSubjectAndBystander();
    $exporter = app(McpOAuthExporter::class);
    $eraser = app(McpOAuthEraser::class);
    $bystanderExport = $exporter->export($bystander->userId, $bystander->userPublicId, $bystander->publicIds);
    $planned = $eraser->erase(...$subject->arguments(McpOAuthEraser::DELETE, isDryRun: true));

    app()->instance(KeysetPages::class, new KeysetPages(1));
    $report = null;
    $statements = recordStatements(static function () use ($eraser, $subject, &$report): void {
        $report = $eraser->erase(...$subject->arguments(McpOAuthEraser::DELETE));
    });

    expect($report?->stores)->toBe($planned->stores)
        ->and($exporter->export($bystander->userId, $bystander->userPublicId, $bystander->publicIds))->toBe($bystanderExport);

    $left = $exporter->export($subject->userId, $subject->userPublicId, $subject->publicIds);

    foreach ($planned->stores as $table => $counts) {
        if (str_contains($table, ':')) {
            continue;
        }

        // Consent evidence stays, unlinked from the person; everything else goes.
        expect($left[$table]['rows'])->toBe([], $table)
            ->and($counts['deleted'] + $counts['anonymised'])->toBeGreaterThan(1, $table)
            ->and(storeReads($statements, $table))->not->toBe([], $table)
            ->each->toEndWith(' limit 1');
    }
});
