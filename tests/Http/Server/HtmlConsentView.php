<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Tests\Http\Server;

use Illuminate\Http\Response;
use Qiick\McpOAuth\Contracts\ConsentViewContract;
use Qiick\McpOAuth\Data\ConsentPageData;
use Symfony\Component\HttpFoundation\Response as SymfonyResponse;

/**
 * A plain HTML consent page: the two tokens an approval must post back (the
 * session's CSRF token and Passport's auth token). The test picks the
 * scopes, role and resources itself, as a user would on the real page.
 */
final class HtmlConsentView implements ConsentViewContract
{
    public function render(array $parameters, ConsentPageData $page): SymfonyResponse
    {
        $resourceRows = '';
        $metadataDocumentHost = isset($page->client['metadataDocumentHost'])
            ? '<p>Client metadata host: '.e($page->client['metadataDocumentHost']).'</p>'
            : '';

        foreach ($page->resourceScopes as $identifier => $scope) {
            $resourceRows .= '<li>'.e($identifier).' ('.e($scope).')</li>';
        }

        return new Response(sprintf(
            '<form method="post" action="/oauth/authorize"><input name="_token" value="%s"><input name="auth_token" value="%s">%s<ul>%s</ul></form>',
            e(csrf_token()),
            e($page->authToken),
            $metadataDocumentHost,
            $resourceRows,
        ));
    }
}
