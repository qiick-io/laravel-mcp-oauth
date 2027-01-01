<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Services;

use Illuminate\Http\Request;
use Qiick\McpOAuth\Data\ConsentDecisionData;

/**
 * Validates a product's effective-access preview using the same pending
 * request and live approval rules, without consuming consent or issuing a grant.
 *
 * @api
 */
final readonly class ConsentPreviewService
{
    public function __construct(
        private PendingAuthorizationRequestService $pending,
        private ConsentPageService $pages,
        private ConsentDecisionService $decisions,
    ) {}

    /**
     * Call from the product's authenticated consent preview route. The session
     * identifies the pending request so a consent token never needs to appear in
     * the preview URL. The query contains only the proposed approval choices.
     */
    public function decision(Request $request): ConsentDecisionData
    {
        $pending = $this->pending->peek($request, isPreview: true);
        $client = $this->pages->clientInfo(
            $pending->client, $pending->authorizationRequest()->getRedirectUri(), $pending->requestedProductScopes,
        );

        return $this->decisions->validate($request, $pending, $client);
    }
}
