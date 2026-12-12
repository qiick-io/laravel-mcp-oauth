<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Views;

use Illuminate\Http\Request;
use Inertia\Deferrable;
use Inertia\IgnoreFirstLoad;
use Inertia\ResponseFactory;
use Inertia\SupportsLiveUpdates;
use Qiick\McpOAuth\Contracts\ConsentViewContract;
use Qiick\McpOAuth\Data\ConsentPageData;
use Symfony\Component\HttpFoundation\Response;

/**
 * Default {@see ConsentViewContract}: the Inertia page `oauth/authorize`, the app-ui
 * registry consent component. Bound only when
 * inertiajs/inertia-laravel is installed. The props mirror {@see ConsentPageData}
 * one to one; docs/consent-page.md documents them and the form the page posts.
 *
 * Shared props that Inertia loads after the first render (deferred, optional
 * or live) are left out. Inertia fetches them with a second GET of the page
 * URL, and a second GET of the authorization endpoint starts a new pending
 * request: Passport replaces `authToken`, so the form on screen could no
 * longer be approved or denied.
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

        $factory = clone app(ResponseFactory::class);
        $sharedProperties = $factory->getShared();
        $sharedProperties = array_filter(
            is_array($sharedProperties) ? $sharedProperties : [],
            static fn (mixed $property): bool => ! $property instanceof IgnoreFirstLoad
                && ! ($property instanceof Deferrable && $property->shouldDefer())
                && ! ($property instanceof SupportsLiveUpdates && $property->isLive()),
        );
        $factory->flushShared();
        $factory->share($sharedProperties);

        if ($page->resourceScopes !== []) {
            $properties['resourceScopes'] = $page->resourceScopes;

            // Preserve repeated resource indicators on reload without changing
            // the host application's Inertia resolver.
            $factory->resolveUrlUsing(static fn (Request $request): string => $request->getRequestUri());
        }

        return $factory->render(self::COMPONENT, $properties)->toResponse($parameters['request']);
    }
}
