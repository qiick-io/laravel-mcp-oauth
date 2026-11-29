<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Views;

use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\ResponseFactory;
use Qiick\McpOAuth\Contracts\ConsentViewContract;
use Qiick\McpOAuth\Data\ConsentPageData;
use Symfony\Component\HttpFoundation\Response;

/**
 * Default {@see ConsentViewContract}: the Inertia page `oauth/authorize`, the app-ui
 * registry consent component (design Resolved #9). Bound only when
 * inertiajs/inertia-laravel is installed. The props mirror {@see ConsentPageData}
 * one to one; docs/consent-page.md documents them and the form the page posts.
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
        ];

        $notices = $page->options->notices;

        if ($page->isInstallationPairing) {
            $properties['isInstallationPairing'] = true;
            $notices[] = 'Pair this phone.';
        }

        $operatorName = $page->client['operatorName'] ?? null;

        if ($operatorName !== null) {
            $notices[] = 'Operated by '.$operatorName.'.';
        }

        if ($notices !== $page->options->notices) {
            $properties['options'] = [...(array) $page->options, 'notices' => $notices];
        }

        if ($page->resourceScopes !== []) {
            $properties['resourceScopes'] = $page->resourceScopes;

            // Preserve repeated resource indicators on reload without changing
            // the host application's Inertia resolver.
            $factory = clone app(ResponseFactory::class);
            $factory->resolveUrlUsing(static fn (Request $request): string => $request->getRequestUri());

            return $factory->render(self::COMPONENT, $properties)->toResponse($parameters['request']);
        }

        return Inertia::render(self::COMPONENT, $properties)->toResponse($parameters['request']);
    }
}
