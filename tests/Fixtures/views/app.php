<?php

use Inertia\Ssr\SsrState;

// The Inertia root view of a test product: the page as `@inertia` reads it
// (view data) and as `<x-inertia::app>` reads it (SSR state).
echo json_encode(['view' => $page, 'state' => app(SsrState::class)->page]);
