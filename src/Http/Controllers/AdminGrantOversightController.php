<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Qiick\McpOAuth\Data\AdminGrantFiltersData;
use Qiick\McpOAuth\Services\AdminGrantOversightService;
use Symfony\Component\HttpFoundation\Response;

/** First-party JSON endpoints for a product's organisation grant administration screen.
 *
 * @internal
 */
final class AdminGrantOversightController
{
    public function index(Request $request, string $organisationId, AdminGrantOversightService $oversight): JsonResponse
    {
        /** @var array{status?: 'active'|'revoked'|null, user?: string|null, client?: string|null, page?: int|numeric-string|null} $validated */
        $validated = $request->validate([
            'status' => ['nullable', Rule::in(['active', 'revoked'])],
            'user' => ['nullable', 'uuid'],
            'client' => ['nullable', 'uuid'],
            'page' => ['nullable', 'integer', 'min:1', 'max:'.AdminGrantFiltersData::maximumPage()],
        ]);
        $filters = new AdminGrantFiltersData($validated['status'] ?? null, $validated['user'] ?? null, $validated['client'] ?? null, (int) ($validated['page'] ?? 1));
        $overview = $oversight->overview($request, $organisationId, $filters);

        return new JsonResponse([
            'grants' => $overview->grants, 'total' => $overview->total, 'page' => $filters->page,
            'pageSize' => AdminGrantFiltersData::pageSize(), 'counts' => ['active' => $overview->active, 'revoked' => $overview->revoked],
        ], headers: ['Cache-Control' => 'no-store']);
    }

    public function destroy(Request $request, string $organisationId, string $grantId, AdminGrantOversightService $oversight): Response
    {
        $oversight->revoke($request, $organisationId, $grantId);

        return response()->noContent();
    }
}
