<?php

declare(strict_types=1);

use Qiick\McpOAuth\Data\ConsentOptionsData;
use Qiick\McpOAuth\Data\ConsentPageData;
use Qiick\McpOAuth\Exceptions\OAuthReportException;
use Qiick\McpOAuth\Services\OAuthExceptionReportService;
use Qiick\McpOAuth\Tests\Support\PackageTestCase;
use Symfony\Component\VarDumper\Cloner\AbstractCloner;
use Symfony\Component\VarDumper\Cloner\VarCloner;
use Symfony\Component\VarDumper\Dumper\CliDumper;
use Symfony\Component\VarDumper\VarDumper;

/** Reproduce Laravel's first boot even after previous tests installed the package casters. */
abstract class LaravelDiagnosticDumpTestCase extends PackageTestCase
{
    protected function setUp(): void
    {
        unset(AbstractCloner::$defaultCasters[ConsentPageData::class], AbstractCloner::$defaultCasters[OAuthReportException::class]);

        parent::setUp();
    }
}

uses(LaravelDiagnosticDumpTestCase::class);

it('redacts the sensitive holders in the original Laravel cloner and in new cloners', function (): void {
    $handler = VarDumper::setHandler(null);
    VarDumper::setHandler($handler);

    expect($handler)->toBeInstanceOf(Closure::class);
    $laravelCloner = array_find(
        (new ReflectionFunction($handler))->getClosureUsedVariables(),
        static fn (mixed $value): bool => $value instanceof AbstractCloner,
    );
    expect($laravelCloner)->toBeInstanceOf(AbstractCloner::class);

    $consentToken = 'local-consent-dump-fixture';
    $page = new ConsentPageData(
        ['id' => 'client', 'name' => 'Local client', 'redirectHost' => 'example.test', 'isNameSelfAsserted' => false, 'isRedirectLoopback' => false],
        authToken: $consentToken,
        options: new ConsentOptionsData([], [], [], false, true),
    );
    $hostDetail = 'local-report-dump-fixture';
    $failure = new class($hostDetail) extends RuntimeException implements JsonSerializable
    {
        public function __construct(public readonly string $detail)
        {
            parent::__construct($detail);
        }

        /** @return array{detail: string} */
        public function jsonSerialize(): array
        {
            return ['detail' => $this->detail];
        }
    };
    $report = OAuthExceptionReportService::forReporting('dump test', $failure);
    $dumper = new CliDumper;

    foreach ([$laravelCloner, new VarCloner] as $cloner) {
        expect($dumper->dump($cloner->cloneVar($page), true))->toContain('Local client')->not->toContain($consentToken)
            ->and($dumper->dump($cloner->cloneVar($report), true))->toContain('MCP OAuth dump test failed')->not->toContain($hostDetail);
    }
});
