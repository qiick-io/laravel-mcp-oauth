<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Str;
use Illuminate\Validation\Validator as ValidatorInstance;
use InvalidArgumentException;
use Laravel\Passport\Client;
use Qiick\McpOAuth\Actions\BlockClientAction;
use Qiick\McpOAuth\Actions\BlockRedirectHostAction;
use Qiick\McpOAuth\Actions\BulkBlockClientsAction;
use Qiick\McpOAuth\Actions\UnblockRedirectHostAction;
use Qiick\McpOAuth\McpOAuthServer;
use Qiick\McpOAuth\Models\OAuthBlockedRedirectHost;
use Qiick\McpOAuth\RedirectUriGuard;
use Qiick\McpOAuth\Services\ClientAdminService;
use Symfony\Component\HttpFoundation\Response;

/**
 * The admin backend for MCP clients and blocked hosts, mounted
 * by McpOAuthAdminRoutes inside the product's admin middleware. The product
 * owns the page: the index answers JSON, and every write answers 204 to a
 * JSON call and redirects back for a form or Inertia post. Input is
 * validated here (a 422 on failure): the package does not depend on
 * illuminate/foundation, so it has no FormRequest. The permission is the
 * product's route middleware.
 *
 * @internal
 */
final class ClientAdminController
{
    public function index(ClientAdminService $clientAdminService): JsonResponse
    {
        return new JsonResponse([
            'clients' => $clientAdminService->clients(),
            'blockedHosts' => $clientAdminService->blockedHosts(),
        ]);
    }

    public function block(Request $request, string $clientId, BlockClientAction $blockClientAction): Response
    {
        /** @var Client $client */
        $client = ClientAdminService::packageClients()->whereKey($clientId)->firstOrFail();
        $blockClientAction->execute($client, $request->user());

        return self::done($request);
    }

    /**
     * 1 to 100 distinct client UUIDs.
     */
    public function bulkBlock(Request $request, BulkBlockClientsAction $bulkBlockClientsAction): Response
    {
        /** @var array{client_ids: list<string>} $validated */
        $validated = Validator::make($request->all(), [
            // `required` refuses an empty list; `uuid` refuses null and non-strings.
            'client_ids' => ['required', 'list', 'max:100'],
            'client_ids.*' => ['uuid', 'distinct'],
        ])->validate();

        $bulkBlockClientsAction->execute($validated['client_ids'], $request->user());

        return self::done($request);
    }

    /**
     * A host (Unicode accepted, stored as ASCII), the match mode (subdomains
     * too unless `exact`) and an optional reason. A host that does not
     * normalise is a 422 on `host`. Lifting a block restores no client, so a
     * broad one is a 422 that says how many it revokes, until `is_confirmed`.
     */
    public function blockHost(Request $request, BlockRedirectHostAction $blockRedirectHostAction, RedirectUriGuard $redirectUriGuard, ClientAdminService $clientAdminService, McpOAuthServer $server): Response
    {
        $validator = Validator::make($request->all(), [
            // Only `string`: the UTS #46 normalisation below refuses a missing,
            // empty or over-long (DNS limit) host.
            'host' => ['string'],
            'match_mode' => ['nullable', 'in:exact,host_and_subdomains'],
            'reason' => ['nullable', 'string', 'max:512'],
            'is_confirmed' => ['nullable', 'boolean'],
        ]);
        $isSubdomainMatched = $request->input('match_mode') !== OAuthBlockedRedirectHost::MATCH_MODE_EXACT;
        $validator->after(static function (ValidatorInstance $validator) use ($request, $redirectUriGuard, $clientAdminService, $server, $isSubdomainMatched): void {
            if ($validator->errors()->isNotEmpty()) {
                return;
            }

            try {
                $host = $redirectUriGuard->normalizeHost($request->string('host')->toString());
            } catch (InvalidArgumentException $exception) {
                $validator->errors()->add('host', $exception->getMessage());

                return;
            }

            if (! $request->boolean('is_confirmed') && $redirectUriGuard->isBroadHostBlock($host, $isSubdomainMatched, $redirectUriGuard->displayHostOf($server->issuer()))) {
                $clientCount = $clientAdminService->countClientsBlockedBy($host, $isSubdomainMatched);
                $revokedClients = $clientCount.' active '.Str::plural('client', $clientCount);
                $validator->errors()->add('is_confirmed', "Blocking {$host} revokes {$revokedClients}, and lifting the block does not restore them. Send is_confirmed to block it anyway.");
            }
        });
        /** @var array{host: string, reason?: string|null} $validated */
        $validated = $validator->validate();

        $blockRedirectHostAction->execute(
            $validated['host'],
            $request->user(),
            $isSubdomainMatched,
            $validated['reason'] ?? null,
        );

        return self::done($request);
    }

    public function unblockHost(Request $request, string $blockedHostId, UnblockRedirectHostAction $unblockRedirectHostAction): Response
    {
        $blockedHost = OAuthBlockedRedirectHost::query()->where('public_id', $blockedHostId)->firstOrFail();
        $unblockRedirectHostAction->execute($blockedHost, $request->user());

        return self::done($request);
    }

    private static function done(Request $request): Response
    {
        return $request->expectsJson() ? response()->noContent() : back();
    }
}
