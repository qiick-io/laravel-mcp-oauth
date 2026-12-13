<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Tests\Http\Server;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Qiick\McpOAuth\Services\ConsentPreviewService;

/** A product's effective-access preview: it reads the same pending request as approval. */
final class ConsentPreviewController
{
    public function __invoke(Request $request, ConsentPreviewService $preview): JsonResponse
    {
        return new JsonResponse(['scopes' => $preview->decision($request)->scopes]);
    }
}
