<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Views;

use Illuminate\Contracts\View\View;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response as IlluminateResponse;
use Inertia\ResponseFactory;
use Qiick\McpOAuth\Contracts\ConsentViewContract;
use Qiick\McpOAuth\Data\ConsentPageData;
use Symfony\Component\HttpFoundation\Response;

/**
 * Default {@see ConsentViewContract}: the Inertia page `oauth/authorize`, the app-ui
 * registry consent component. Bound only when
 * inertiajs/inertia-laravel is installed. The props mirror {@see ConsentPageData}
 * one to one; docs/consent-page.md documents them and the form the page posts.
 *
 * The page carries no `deferredProps` or `liveProps`, wherever the product's
 * deferred or live props sit (top level, nested, behind a closure or a
 * property provider). With them Inertia would reload the page with a second
 * GET of the authorization endpoint, which starts a new pending request:
 * Passport replaces `authToken`, so the form on screen could no longer be
 * approved or denied. Those props are left out of the page; optional props
 * are left out as Inertia always does on a first load.
 *
 * @internal
 */
final class InertiaConsentView implements ConsentViewContract
{
    public const string COMPONENT = 'oauth/authorize';

    public function render(array $parameters, ConsentPageData $page): Response
    {
        // ConsentOptionsData and ConsentOptionData are readonly objects with public
        // properties: they serialise to exactly the documented props.
        $properties = [
            'client' => $page->client,
            'authToken' => $page->authToken,
            'options' => $page->options,
            'advanced' => $page->advanced,
            'requestedProductScopes' => $page->requestedProductScopes,
        ];

        if ($page->isInstallationPairing) {
            $properties['isInstallationPairing'] = true;
        }

        $factory = app(ResponseFactory::class);

        if ($page->resourceScopes !== []) {
            $properties['resourceScopes'] = $page->resourceScopes;

            // Preserve repeated resource indicators on reload without changing
            // the host application's Inertia resolver.
            $factory = clone $factory;
            $factory->resolveUrlUsing(static fn (Request $request): string => $request->getRequestUri());
        }

        return self::withoutReloads($factory->render(self::COMPONENT, $properties)->toResponse($parameters['request']));
    }

    /**
     * Removes the metadata that makes the Inertia client request the page
     * again: the Inertia JSON page, or the page in the root view's data.
     */
    private static function withoutReloads(Response $response): Response
    {
        $original = $response instanceof IlluminateResponse || $response instanceof JsonResponse ? $response->getOriginalContent() : null;
        $page = $original instanceof View ? $original->getData()['page'] ?? null : $original;

        if (! is_array($page) || (! isset($page['deferredProps']) && ! isset($page['liveProps']))) {
            return $response;
        }

        unset($page['deferredProps'], $page['liveProps']);

        if ($response instanceof JsonResponse) {
            return $response->setData($page);
        }

        assert($original instanceof View && $response instanceof IlluminateResponse);

        return $response->setContent($original->with('page', $page));
    }
}
