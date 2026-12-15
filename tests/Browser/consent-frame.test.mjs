import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canRenderConsentPage } from '../../resources/js/consent-frame.mjs';

test('allows consent controls in a top-level browser document', () => {
    const topLevelWindow = {};
    topLevelWindow.top = topLevelWindow;

    assert.equal(canRenderConsentPage(topLevelWindow), true);
});

test('withholds consent controls in frames and during server rendering', () => {
    assert.equal(canRenderConsentPage({ top: {} }), false);
    assert.equal(canRenderConsentPage({ top: null }), false);
    assert.equal(canRenderConsentPage(), false);
});
