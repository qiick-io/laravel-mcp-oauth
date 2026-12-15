/** Gate the consent controls until the browser confirms a top-level document. */
export function canRenderConsentPage(browserWindow = globalThis.window) {
    return browserWindow !== undefined && browserWindow.top === browserWindow;
}
