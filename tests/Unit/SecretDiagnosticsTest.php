<?php

declare(strict_types=1);

use GuzzleHttp\Psr7\Response as PsrResponse;
use GuzzleHttp\Psr7\ServerRequest;
use Illuminate\Config\Repository;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Database\QueryException;
use Illuminate\Events\Dispatcher;
use Illuminate\Hashing\BcryptHasher;
use Illuminate\Http\Request;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Event;
use Laravel\Passport\Bridge\AccessTokenRepository;
use Laravel\Passport\Bridge\AuthCodeRepository;
use Laravel\Passport\Bridge\Client as BridgeClient;
use Laravel\Passport\Bridge\ClientRepository as BridgeClientRepository;
use Laravel\Passport\Bridge\RefreshTokenRepository;
use Laravel\Passport\Bridge\ScopeRepository;
use Laravel\Passport\Client;
use Laravel\Passport\ClientRepository;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequest;
use Monolog\Formatter\NormalizerFormatter;
use Qiick\McpOAuth\Actions\RevokeAuthCodeTokensAction;
use Qiick\McpOAuth\Bridge\FamilyRevokingRefreshTokenRepository;
use Qiick\McpOAuth\Bridge\McpAuthCodeGrant;
use Qiick\McpOAuth\Bridge\McpOAuthAccessToken;
use Qiick\McpOAuth\Bridge\ProtectedPassportCryptKey;
use Qiick\McpOAuth\Bridge\ResourceRefreshGrant;
use Qiick\McpOAuth\Contracts\GrantStoreContract;
use Qiick\McpOAuth\Data\ConsentOptionsData;
use Qiick\McpOAuth\Data\ConsentPageData;
use Qiick\McpOAuth\Data\PendingAuthorizationRequestData;
use Qiick\McpOAuth\Data\PendingRevocationData;
use Qiick\McpOAuth\Enums\RevocationReasonEnum;
use Qiick\McpOAuth\Exceptions\OAuthReportException;
use Qiick\McpOAuth\Http\Controllers\IssueTokenController;
use Qiick\McpOAuth\McpBearerTokenResponse;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\RedirectUriGuard;
use Qiick\McpOAuth\Services\AuthorizationResponseService;
use Qiick\McpOAuth\Services\GrantBindingsService;
use Qiick\McpOAuth\Services\OAuthExceptionReportService;
use Qiick\McpOAuth\Services\ResourceIndicatorsService;
use Qiick\McpOAuth\Services\TokenErrorResponseService;
use Qiick\McpOAuth\Testing\FakeApiKeyAuthenticator;
use Qiick\McpOAuth\Testing\FakeGrantStore;
use Qiick\McpOAuth\Testing\FakeMcpCredentialBinder;
use Qiick\McpOAuth\Tests\Support\TestUser;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Symfony\Component\VarDumper\Cloner\VarCloner;
use Symfony\Component\VarDumper\Dumper\CliDumper;

const DIAGNOSTIC_SECRET = 'ak_diagnostic_fixture';

function diagnosticConsentPage(): ConsentPageData
{
    return new ConsentPageData(
        ['id' => 'client', 'name' => 'Local client', 'redirectHost' => 'example.test', 'isNameSelfAsserted' => false, 'isRedirectLoopback' => false],
        authToken: DIAGNOSTIC_SECRET,
        options: new ConsentOptionsData([], [], [], false, true),
    );
}

it('preserves a protected Passport key passphrase for signing', function (): void {
    $key = Mockery::mock(CryptKeyInterface::class, ['getPassPhrase' => DIAGNOSTIC_SECRET]);
    $protectedKey = new ProtectedPassportCryptKey($key);

    expect($protectedKey->getPassPhrase())->toBe(DIAGNOSTIC_SECRET)
        ->and(print_r($protectedKey, true))->not->toContain(DIAGNOSTIC_SECRET);
});

/** @return list<object> */
function diagnosticSecretHolders(): array
{
    $request = Request::create('/mcp');
    $bearer = new FakeApiKeyAuthenticator([DIAGNOSTIC_SECRET], [DIAGNOSTIC_SECRET.'-forbidden']);
    $credential = $bearer->authenticate($request, DIAGNOSTIC_SECRET);
    $binder = new FakeMcpCredentialBinder;
    $binder->bindApiKey($request, $credential);

    $pendingRequest = new AuthorizationRequest;
    $pendingRequest->setState(DIAGNOSTIC_SECRET);
    $pendingRequest->setCodeChallenge(DIAGNOSTIC_SECRET);
    $pending = new PendingAuthorizationRequestData($pendingRequest, new Client, new TestUser, null, 'en', 'resource');
    $revocation = new PendingRevocationData(DIAGNOSTIC_SECRET, 'client', 'grant', RevocationReasonEnum::User);

    $key = new class(DIAGNOSTIC_SECRET) implements CryptKeyInterface
    {
        public function __construct(private readonly string $key) {}

        public function getKeyPath(): string
        {
            return '';
        }

        public function getPassPhrase(): ?string
        {
            return null;
        }

        public function getKeyContents(): string
        {
            return $this->key;
        }
    };
    $token = new McpOAuthAccessToken(null, [], new BridgeClient('client'), null, false);
    $token->setPrivateKey($key);
    $events = new Dispatcher;
    $config = new Repository(['passport' => ['private_key' => DIAGNOSTIC_SECRET]]);
    $mcpServer = new McpOAuthServer($config);
    $codeGrant = new McpAuthCodeGrant(new AuthCodeRepository, new RefreshTokenRepository($events), new DateInterval('PT10M'), new RedirectUriGuard);
    $refreshTokens = new FamilyRevokingRefreshTokenRepository($events, new FakeGrantStore, $config, new GrantBindingsService);
    $refreshGrant = new ResourceRefreshGrant($refreshTokens, $config, new ResourceIndicatorsService($mcpServer));

    foreach ([$codeGrant, $refreshGrant] as $grant) {
        $grant->setPrivateKey($key);
        $grant->setEncryptionKey(DIAGNOSTIC_SECRET);
    }

    $clientRepository = new ClientRepository;
    $leagueServer = new AuthorizationServer(
        new BridgeClientRepository($clientRepository, new BcryptHasher),
        new AccessTokenRepository($events),
        new ScopeRepository($clientRepository),
        $key,
        DIAGNOSTIC_SECRET,
    );

    $response = new McpBearerTokenResponse;
    $response->setEncryptionKey(DIAGNOSTIC_SECRET);

    return [diagnosticConsentPage(), $pending, $revocation, $bearer, $binder, $token, $codeGrant, $refreshGrant, $mcpServer, new AuthorizationResponseService($leagueServer, $mcpServer), $response];
}

it('keeps secrets out of native dumps, exports and Symfony dumps', function (): void {
    foreach (diagnosticSecretHolders() as $holder) {
        ob_start();

        try {
            var_dump($holder);
            $dump = (string) ob_get_contents();
        } finally {
            ob_end_clean();
        }
        $symfonyDump = (new CliDumper)->dump((new VarCloner)->cloneVar($holder), true);

        $class = $holder::class;
        expect(str_contains($dump, DIAGNOSTIC_SECRET))->toBeFalse("var_dump exposed a secret in {$class}.")
            ->and(str_contains(print_r($holder, true), DIAGNOSTIC_SECRET))->toBeFalse("print_r exposed a secret in {$class}.")
            ->and(str_contains((string) $symfonyDump, DIAGNOSTIC_SECRET))->toBeFalse("VarDumper exposed a secret in {$class}.");

        if (! $holder instanceof ConsentPageData) {
            expect(str_contains(var_export($holder, true), DIAGNOSTIC_SECRET))->toBeFalse("var_export exposed a secret in {$class}.");
        }
    }
});

it('keeps secrets out of PHP and JSON serialization and preserves direct consent and fake access', function (): void {
    foreach (diagnosticSecretHolders() as $holder) {
        expect(fn () => serialize($holder))->toThrow(Exception::class)
            ->and(json_encode($holder, JSON_THROW_ON_ERROR))->not->toContain(DIAGNOSTIC_SECRET);
    }

    $page = diagnosticConsentPage();
    $tokenProperty = new ReflectionProperty(ConsentPageData::class, 'authToken');
    expect($tokenProperty->isPublic())->toBeTrue()->and($tokenProperty->isReadOnly())->toBeTrue();
    $safePage = (array) $page;
    unset($safePage['authToken']);
    expect($page->jsonSerialize())->toBe($safePage);
    $bearer = new FakeApiKeyAuthenticator([DIAGNOSTIC_SECRET]);
    $binder = new FakeMcpCredentialBinder;
    $request = Request::create('/mcp');
    $credential = $bearer->authenticate($request, DIAGNOSTIC_SECRET);
    $bearer->authenticatedBearers[] = 'new-entry';
    $binder->boundApiKeys = [$credential];
    $copy = clone $binder;
    unset($copy->unknown);
    expect(isset($copy->boundApiKeys))->toBeTrue();
    unset($copy->boundApiKeys);

    expect(isset($page->authToken, $bearer->authenticatedBearers, $binder->boundApiKeys))->toBeTrue()
        ->and(isset($page->unknown) || isset($binder->unknown))->toBeFalse()
        ->and($page->authToken)->toBe(DIAGNOSTIC_SECRET)
        ->and($bearer->authenticatedBearers)->toBe([DIAGNOSTIC_SECRET, 'new-entry'])
        ->and($binder->boundApiKeys)->toBe([$credential])
        ->and(isset($copy->boundApiKeys))->toBeFalse()
        ->and(fn () => $copy->boundApiKeys)->toThrow(Error::class, 'Credential history must be initialized before access.')
        ->and(fn () => $copy->boundApiKeys = 'invalid')->toThrow(TypeError::class, 'Credential history can only be assigned an array.')
        ->and(fn () => $copy->unknown = [])->toThrow(TypeError::class, 'Credential history can only be assigned an array.');

    $warnings = [];
    set_error_handler(static function (int $severity, string $message) use (&$warnings): bool {
        $warnings[] = [$severity, $message];

        return true;
    });

    try {
        expect($binder->unknown)->toBeNull();
    } finally {
        restore_error_handler();
    }

    expect($warnings)->toBe([
        [E_USER_WARNING, 'Undefined property: '.FakeMcpCredentialBinder::class.'::$unknown'],
    ]);
});

it('redacts bearer and authorization-code exchange arguments with trace capture enabled', function (): void {
    $previous = ini_set('zend.exception_ignore_args', '0');
    $bearer = new FakeApiKeyAuthenticator([], [DIAGNOSTIC_SECRET]);
    $request = Request::create('/mcp', server: ['HTTP_AUTHORIZATION' => 'Bearer '.DIAGNOSTIC_SECRET]);

    try {
        $bearer->authenticate($request, DIAGNOSTIC_SECRET);
        test()->fail('Expected the fake to refuse the bearer.');
    } catch (HttpException $exception) {
        $arguments = $exception->getTrace()[0]['args'];
        expect($exception->getStatusCode())->toBe(403)
            ->and($arguments)->toHaveCount(2)
            ->and($arguments[0])->toBeInstanceOf(SensitiveParameterValue::class)
            ->and($arguments[1])->toBeInstanceOf(SensitiveParameterValue::class);
        $grant = new McpAuthCodeGrant(new AuthCodeRepository, new RefreshTokenRepository(new Dispatcher), new DateInterval('PT10M'), new RedirectUriGuard);
        $exchange = (new ServerRequest('POST', '/oauth/token'))->withParsedBody(['client_id' => 'client', 'code' => DIAGNOSTIC_SECRET]);

        try {
            $grant->respondToAccessTokenRequest($exchange, new McpBearerTokenResponse, new DateInterval('PT1H'));
            test()->fail('Expected the unconfigured grant to refuse the exchange.');
        } catch (Error $failure) {
            $frame = array_find($failure->getTrace(), static fn (array $frame): bool => ($frame['class'] ?? null) === McpAuthCodeGrant::class);
            expect($frame['args'][0])->toBeInstanceOf(SensitiveParameterValue::class)
                ->and($frame['args'][1])->toBeInstanceOf(SensitiveParameterValue::class);
        }
    } finally {
        ini_set('zend.exception_ignore_args', (string) $previous);
    }
});

it('keeps secrets out of normalized log context and token outage reports', function (): void {
    $formatter = new NormalizerFormatter;

    foreach (diagnosticSecretHolders() as $holder) {
        expect(json_encode($formatter->normalizeValue($holder), JSON_THROW_ON_ERROR))->not->toContain(DIAGNOSTIC_SECRET);
    }

    $messages = [];
    Event::listen(MessageLogged::class, static function (MessageLogged $logged) use (&$messages, $formatter): void {
        $messages[] = [$logged->message, $formatter->normalizeValue($logged->context)];
    });
    $server = Mockery::mock(AuthorizationServer::class);
    $driverError = new TypeError(DIAGNOSTIC_SECRET);
    $cause = new PDOException(DIAGNOSTIC_SECRET, 4321, $driverError);
    $cause->errorInfo = ['HY000', 4321, DIAGNOSTIC_SECRET];
    $failure = new QueryException('testing', 'select ?', [DIAGNOSTIC_SECRET], $cause);
    $queryClass = new ReflectionClass(QueryException::class);

    if ($queryClass->hasProperty('connectionDetails')) {
        $queryClass->getProperty('connectionDetails')->setValue($failure, ['database' => DIAGNOSTIC_SECRET]);
    }

    $reports = [];
    app(ExceptionHandler::class)->reportable(static function (QueryException $reported) use (&$reports): void {
        $reports[] = $reported;
    });
    $server->shouldReceive('respondToAccessTokenRequest')->once()->andThrow($failure);
    app()->instance(GrantStoreContract::class, new FakeGrantStore);
    $controller = new IssueTokenController($server, app(TokenErrorResponseService::class), app(RevokeAuthCodeTokensAction::class));
    $response = $controller->issueToken(new ServerRequest('POST', '/oauth/token'), new PsrResponse);

    expect($response->getStatusCode())->toBe(503)
        ->and($reports)->toHaveCount(1)
        ->and($reports[0])->toBe($failure)
        ->and($reports[0]->getFile())->toBe($failure->getFile())
        ->and($reports[0]->getLine())->toBe($failure->getLine())
        ->and($reports[0]->getConnectionName())->toBe('testing')
        ->and($reports[0]->getBindings())->toBe([])
        ->and($reports[0]->getSql())->toBe('[redacted]')
        ->and($reports[0]->errorInfo)->toBeNull()
        ->and($reports[0]->getPrevious())->toBeInstanceOf(PDOException::class)
        ->and($reports[0]->getPrevious()->getFile())->toBe($cause->getFile())
        ->and($reports[0]->getPrevious()->getLine())->toBe($cause->getLine())
        ->and($reports[0]->getPrevious()->getCode())->toBe(4321)
        ->and($cause->errorInfo)->toBeNull()
        ->and($reports[0]->getPrevious()->getPrevious())->toBeInstanceOf(TypeError::class)
        ->and(print_r($reports[0], true))->not->toContain(DIAGNOSTIC_SECRET)
        ->and(json_encode($messages, JSON_THROW_ON_ERROR))->toContain(PDOException::class)->not->toContain(DIAGNOSTIC_SECRET);
});

it('reports a final internal exception with the original class and cause', function (): void {
    $cause = new LogicException(DIAGNOSTIC_SECRET);
    $previous = ini_set('zend.exception_ignore_args', '0');

    try {
        $makeFailure = static fn (string $message): DOMException => new DOMException($message, 12, $cause);
        $failure = $makeFailure(DIAGNOSTIC_SECRET);
    } finally {
        ini_set('zend.exception_ignore_args', (string) $previous);
    }

    $originalTrace = $failure->getTrace();
    expect($originalTrace[0]['args'])->toBe([DIAGNOSTIC_SECRET]);
    $redactedTrace = array_map(static function (array $frame): array {
        unset($frame['args'], $frame['object']);

        return $frame;
    }, $originalTrace);
    $file = $failure->getFile();
    $line = $failure->getLine();
    $reports = [];
    app(ExceptionHandler::class)->reportable(static function (DOMException $reported) use (&$reports): void {
        $reports[] = $reported;
    });

    report(OAuthExceptionReportService::forReporting('cache check', $failure));

    expect($reports)->toBe([$failure])
        ->and($failure->getFile())->toBe($file)
        ->and($failure->getLine())->toBe($line)
        ->and($failure->getPrevious())->toBe($cause)
        ->and($failure->getTrace())->toBe($redactedTrace)
        ->and(print_r($failure, true))->not->toContain(DIAGNOSTIC_SECRET);
});

it('preserves typed host properties even when their names match database diagnostics', function (): void {
    $failure = new class('audit sink', DIAGNOSTIC_SECRET) extends RuntimeException
    {
        public readonly array $errorInfo;

        public readonly string $sql;

        public readonly array $bindings;

        public function __construct(public readonly string $component, string $message)
        {
            parent::__construct($message);
            $this->errorInfo = ['offline'];
            $this->sql = 'unrelated host diagnostic';
            $this->bindings = ['worker'];
        }
    };
    $reports = [];
    app(ExceptionHandler::class)->reportable(static function (RuntimeException $reported) use (&$reports): void {
        $reports[] = [$reported, $reported->component, $reported->errorInfo, $reported->sql, $reported->bindings];
    });

    report(OAuthExceptionReportService::forReporting('connected app revocation', $failure));

    expect($reports)->toBe([[$failure, 'audit sink', ['offline'], 'unrelated host diagnostic', ['worker']]]);
});

it('keeps safe metadata for the whole cause chain when an error supplies its own JSON', function (): void {
    $cause = new class(DIAGNOSTIC_SECRET) extends RuntimeException implements JsonSerializable
    {
        public function __construct(private readonly string $detail)
        {
            parent::__construct($detail);
        }

        /** @return array{detail: string} */
        public function jsonSerialize(): array
        {
            return ['detail' => $this->detail];
        }
    };
    $failure = new RuntimeException(DIAGNOSTIC_SECRET, 41, $cause);

    $report = OAuthExceptionReportService::forReporting('cache check', $failure);
    $context = (new NormalizerFormatter)->normalizeValue($report);

    expect($report)->toBeInstanceOf(OAuthReportException::class)
        ->and($report->getPrevious())->toBe($failure)
        ->and($failure->getPrevious())->toBe($cause)
        ->and($context['causes'])->toHaveCount(2)
        ->and($context['causes'][0])->toMatchArray([
            'class' => RuntimeException::class,
            'message' => 'MCP OAuth cache check failed (RuntimeException).',
            'code' => 41,
            'file' => $failure->getFile(),
            'line' => $failure->getLine(),
        ])
        ->and($context['causes'][1])->toMatchArray([
            'class' => $cause::class,
            'message' => 'MCP OAuth cache check failed ('.$cause::class.').',
            'code' => 0,
            'file' => $cause->getFile(),
            'line' => $cause->getLine(),
        ])
        ->and(($context['causes'][0]['trace'] ?? null) === $failure->getTrace())->toBeTrue()
        ->and(($context['causes'][1]['trace'] ?? null) === $cause->getTrace())->toBeTrue()
        ->and(json_encode($context, JSON_THROW_ON_ERROR))->not->toContain(DIAGNOSTIC_SECRET);
});

it('uses a redacted report for exceptions with their own reporter', function (): void {
    $failure = new class(DIAGNOSTIC_SECRET) extends RuntimeException
    {
        public function report(): never
        {
            throw new LogicException('A self-reporting exception can send its own diagnostics.');
        }
    };

    $report = OAuthExceptionReportService::forReporting('cache check', $failure);

    expect($report)->toBeInstanceOf(OAuthReportException::class)
        ->and($report->getPrevious())->toBe($failure);
    report($report);
});
