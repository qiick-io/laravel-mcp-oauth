# Consent page interface

The package coordinates the OAuth consent screen for `GET /oauth/authorize` and
handles the decision on `POST` (approve) and `DELETE` (deny) of the same path.
The page component itself belongs to the app-ui registry (decision
2026-11-22); this file is the contract that component implements.

## How the page is rendered

1. `ValidateAuthorizationRequestMiddleware` has already checked PKCE `S256`,
   `resource`, the client, the blocked hosts and the `redirect_uri` (exactly as
   registered, except the port of an HTTP loopback callback, RFC 8252 §7.3).
   Every refusal before this point is a JSON 400, never a redirect. A
   browser document navigation (`Sec-Fetch-Dest: document`) gets the same
   status and headers as an `HttpException` instead, which the product's
   exception handler renders as its own error page. An Inertia visit
   (`X-Inertia`) gets a 409 `X-Inertia-Location` to the same URL, so the
   browser loads that error page as a full page. A browser that sends no
   Fetch Metadata sees the JSON.
2. A guest is sent to the `login` route; the full authorize URL is kept as the
   intended URL, so the user comes back here after password or passkey login.
3. `ConsentPageService` asks the product's `ConsentProviderContract::options()` what
   this user may grant this client, caps the choices to the explicit product scope
   request, and passes a `ConsentPageData` to the bound `ConsentViewContract`.
4. With `inertiajs/inertia-laravel` installed the default view is
   `InertiaConsentView`, which renders the Inertia page **`oauth/authorize`**.
   A product without Inertia binds its own `ConsentViewContract`.
   The page carries no `deferredProps` or `liveProps` metadata, wherever the
   product's deferred or live props sit: Inertia would reload them with a
   second `GET /oauth/authorize`, which starts a new pending request and
   voids the form's `authToken`. Deferred props are left out of the page and
   live props are sent without listeners.

The page is shown on every authorization: a grant narrows scopes, role and
resources, and only the user can choose that again. It is served with
`X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'`.

## Browser and confirmation protections

`mcp-oauth.bind_consent_to_browser` is on by default. Set it to `false` only
for a plain-HTTP localhost issuer whose browser drops `Secure` cookies there
(Safari does): consent then answers 403. Never turn it off on an HTTPS issuer.
The initial validated authorize GET issues the `__Host-mcp-oauth-consent`
cookie and redirects to a continuation on the same route. The cookie has
`Secure`, `HttpOnly`, `SameSite=Lax`, path `/` and no Domain. Keep it covered
by the Laravel `web` group's cookie encryption. The continuation preserves
repeated RFC 8707 parameters through sign-in. It has ten minutes to reach a
consent page. The first render starts a separate ten-minute decision window
with the same browser proof. Reloading that page keeps the existing deadline.
Rendering the page, previewing access and submitting either decision require
the matching cookie. A local 403 asks the user to start authorization again
after a forwarded continuation, missing cookie, expiry or replay. A committed
decision deletes the cookie and consumes its cache claim. Field errors keep
the pending form available. Starting a new authorization in the same browser
replaces its consent cookie. `prompt=none` never sets the cookie.

Anyone opening the original authorize URL can start a new consent in their
own browser. The browser check applies to the continuation and its decisions.
Allow for two authorize GETs for a signed-in user and commonly three for a
guest going through login. Each GET counts toward the authorize IP and
per-client limits. Users behind the same address share the applicable client
bucket. Approve and Deny also use the authorize IP limiter.

Import `vendor/qiick/laravel-mcp-oauth/resources/js/consent-frame.mjs` into the
product's consent component. Call `canRenderConsentPage()` after mounting.
Keep the form, Approve and Deny controls unmounted until it returns `true`.
This also keeps an SSR page and its first client render in agreement. If the
page is framed, show a localized message asking the user to start authorization
in a top-level browser tab. Leave the top window alone and keep the response
headers in place. [RFC 9700 §4.16](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.16)

Bind `ConsentStepUpContract` to the product's existing F-step-up verifier.
When `isApprovalStepUpRequired` is present, let the user confirm through the
app-ui `StepUpDialog` before posting Approve. The adapter receives the current
Passport session user, purpose `mcp-oauth.approve` and the pending `auth_token`
as the server-side target. Validate the product's method-bearing confirmation
against the same user, session and credential generation. Accept a
user-verified passkey or password plus TOTP verified less than 300 seconds
ago. Refuse impersonation even with a previously valid confirmation. Never
accept a client-provided timestamp, a legacy password confirmation timestamp
or credentials sent to the OAuth decision route. Deny stays available without
confirmation. On missing or expired step-up, return the product's 423 response
and let the user confirm and resubmit the same selection. Keep the proof in
memory until submission. Keep proofs and pending tokens out of logs.
[Fleet step-up standard](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0009-step-up-confirmation-standard.md)
[App UI integration](https://github.com/qiick-io/app-ui/blob/develop/docs/optional/step-up-confirmation.md)

An upstream HTTP Basic challenge can coexist with the browser session. Its
header never substitutes for the product session or step-up. Requests carrying
Bearer or other API authorization headers cannot approve consent.

## Props

The default view builds its props from `Qiick\McpOAuth\Data\ConsentPageData`.
Custom views should read `$page->authToken` explicitly when building the form
props because generic JSON encoding omits it.

```ts
interface ConsentOptionData {
    value: string;
    label: string;
    /** false: show it, disabled, so the user sees what they cannot give */
    isGrantable: boolean;
    description: string | null;
    /** Scope-only opt-in flag. Always start this checkbox unchecked. */
    isSensitive?: boolean;
}

interface OAuthAuthorizePageProps {
    client: {
        id: string; // Passport client UUID
        /** Show the name as a claim whenever isNameSelfAsserted is true */
        name: string;
        /** The host the grant returns to (or the scheme of a private-use URI) */
        redirectHost: string;
        /** The hostname of the fetched client metadata document */
        metadataDocumentHost?: string;
        isNameSelfAsserted: boolean;
        /** Present for first-party Companion clients enrolled by the server */
        operatorName?: string;
        /**
         * The callback this request returns to is loopback http (127.0.0.1,
         * localhost, [::1]): warn that the code goes to a program on this
         * computer, whichever program listens on that port. A caution,
         * not evidence of the app's identity: keep showing the return host
         * and the self-asserted name.
         */
        isRedirectLoopback: boolean;
    };
    /** Must be posted back as `auth_token` */
    authToken: string;
    /**
     * The Advanced section, closed by default: the client id, registration
     * source, the requested protocol resources, the callback this approval returns to, then what
     * the client registered (callbacks, website, terms, privacy policy,
     * contacts, software), each row only when it has a value. The registered
     * fields are the client's own claim.
     */
    advanced: { key: string; label: string; value: string }[];
    /** Present when consent covers an additional RFC 8707 resource. */
    resourceScopes?: Record<string, string>;
    /** Explicit product levels before user narrowing. Empty means unspecified. */
    requestedProductScopes: string[];
    /** Present for a consent that authorizes pairing with this installation. */
    isInstallationPairing?: true;
    isApprovalStepUpRequired?: true;
    options: {
        scopes: ConsentOptionData[];
        /** Empty: the product has no role choice; post no `role` */
        roles: ConsentOptionData[];
        /** Collections, areas, …; may be empty */
        resources: ConsentOptionData[];
        /** More than one: the user must pick one by UUID; one: preselected; none: hidden */
        organisations: ConsentOptionData[];
        /** true: at least one resource, or an explicit "all resources" */
        isResourceSelectionRequired: boolean;
        /** false: explain why and offer only "Deny" */
        canGrant: boolean;
        notices: string[];
        workspaceName: string | null;
        /** Same-origin product endpoint returning { can: string, cannot: string }. */
        effectiveAccessUrl: string | null;
    };
}
```

Translate the Advanced rows by their stable `key` and use `label` as the
English fallback. The keys are `client_id`, `registered_through`, `resource`,
`returns_to`, `callbacks`, `website`, `terms`, `privacy_policy`,
`contacts` and `software`. Render localized pairing and operator notices
from `isInstallationPairing` and `client.operatorName`. Product-supplied
`options.notices` are passed through as supplied.

Set `mcp-oauth.cimd.consent_displays_metadata_document_host` to `true`
after the product consent page displays `client.metadataDocumentHost`.
The declaration and the product's CIMD setting adapter are both required
for fetched clients to reach consent.

What the page must show:

- the client name, `metadataDocumentHost` when present, and `redirectHost`
  prominently. When
  `isNameSelfAsserted` is true, label the name as the client's own claim.
  For a first-party client, display its `operatorName`;
- a warning when `isRedirectLoopback` is true that the authorization code
  goes to whichever program is listening on the callback port on this device;
- the scopes, roles, resources and organisations, with non-grantable options
  visible but disabled;
- each requested protocol resource in `resourceScopes`, which is independent
  of the product permissions in `options.resources`;
- every entry of `notices`.

The OAuth `scope` parameter may include product scopes alongside the wire
scope, for example `mcp:use brain:write`. A write request also allows the
corresponding read choice. For an omitted or wire-only scope, the user may
choose any product permission they may grant. Preselect only eligible read
levels for that case. The product reports supported levels in `options.scopes`
with `isGrantable` false for any level the current user cannot grant.
Scope tokens outside the product vocabulary are ignored. The server stores
the recognized request before rendering and rechecks approvals against it.
Product scopes do not become Passport token scopes.

Mark a product scope sensitive with `ConsentOptionData(isSensitive: true)`.
Start each sensitive scope unchecked even when the client explicitly requested
it. An intentional check adds the scope both to `scopes[]` and to
`sensitive_scopes[]`. Unchecking removes it from both fields. The server
requires these selections to agree and checks the scope classification again
against the choices rendered on that page. A changed classification requires
a new consent page. The product store copies `ConsentDecisionData::sensitiveScopes`
into the grant's existing metadata or equivalent storage and returns it in
`GrantRecordData::sensitiveScopes`. The consent evidence row also records a
nonempty subset under `metadata.sensitive_scopes`.

Use the real organisation name as the organisation option's label and its
UUID as the value. Supply `workspaceName` when the product fixes a workspace.
If the product sets `effectiveAccessUrl`, pass the current selection to that
authenticated endpoint and show its server-computed summary. Pass the
product controller to `McpOAuthRoutes::register()` to mount the preview
under the OAuth gate and the same session guard as approval. The preview has
its own per-IP throttle using the authorize limit. Use
`ConsentPreviewService::decision()` to check the same pending scope request,
organisation and product perimeter as approval. The preview query uses the
approval field names, excluding `auth_token`, which stays in the session.

When `isInstallationPairing` is true, display “Pair this phone”. The
authorization request's installation id and key thumbprint stay in the
server session and travel to the grant without being posted by the form.

For registered resources, the append-only record captures the entire displayed
map in `oauth_consent_records.resource_scopes` for either decision.
`McpConsentApprovedEvent::resourceScopes` carries the same approved pairs.

## Form

Both actions post to the same URL, `/oauth/authorize` (route names
`passport.authorizations.approve` and `passport.authorizations.deny`), behind
`web`, the `passport.guard` session guard and `verified`. When Passport
uses the default guard, both steps use that guard. With Inertia, the XSRF cookie covers CSRF; a
plain HTML form must include `_token`.

What the package does not decide, and the product must:

- **Deactivated accounts.** The package checks only `auth` and `verified`.
  A user who may sign in but must not connect apps gets `canGrant: false` from
  `ConsentProviderContract::options()`, or is stopped by middleware the product appends
  to its `web` group (the same goes for enforcing two-factor enrolment).
- **Email verification.** `verified` sends an unverified browser approval to
  the `verification.notice` route; without that route the request is a 500.
  A request that expects JSON gets a 403 instead.
- **`prompt`.** `consent` is honoured. `none` returns `consent_required` to a
  client the signed-in user has an active grant for. Anyone else gets a local
  400 `interaction_required`, because any client can register itself (RFC 9700
  §4.11.2). `login` is ignored, because Passport would sign the user out on a
  plain GET.

Approve, `POST /oauth/authorize`:

| Field | Type | Rule |
| --- | --- | --- |
| `auth_token` | string | the `authToken` prop; anything else is a 403 |
| `scopes[]` | list of strings | at least one; each within the pending scope request and currently grantable |
| `sensitive_scopes[]` | list of strings | exactly the sensitive subset of `scopes[]` explicitly checked by the user |
| `role` | string | required and grantable when `roles` is not empty; refused when it is |
| `resources[]` | list of strings | each offered and grantable |
| `all_resources` | boolean | explicit "every resource"; `resources[]` is then ignored |
| `organisation` | string | required with two or more organisations; must be offered and grantable |

Errors come back as normal Laravel validation errors (422, or the Inertia
error bag) on those field names; the pending request stays in place, so
the user can correct and post again. The session holds only Passport's
`authToken`. The serialized request and the record of the rendered page live
in the application cache under `mcp-oauth:v1:pending-authorization:` and a
hash of the user identifier, encrypted with the application key, one entry per
consent page keyed by a hash of its `authToken`, for ten minutes (an
authorization request's lifetime, not the session's). A
`cookie` session driver thus stays within the browser's 4,096-byte cookie
limit. A user keeps the newest ten pending pages across browsers; a decision,
a refusal or logout forgets its own page, and erasure forgets all of them.
Every write and the erasure take a per-user cache lock. Residual after
erasure: a write already in flight (a page that was rendering, or a writer whose
lock lease ran out) can still store one entry after the eraser returns. It is
ciphertext under the application key, no read uses it once the product has
deleted the user, and it expires within ten minutes. Every web replica must
use the same private cache store with atomic `add` and locks (database or
Redis), written only by the application; the `array` store and per-replica
`file` stores lose the pending request between requests and refuse the
decision with 403. The product's `ConsentProviderContract::validate()`
runs after these checks and may add its own field errors. The pending scope
request is read from the cached record for this page. In-flight consent
pages rendered before this field was recorded must be opened again.

Deny, `DELETE /oauth/authorize` with `auth_token` only.

One consent page yields one decision. Approve and Deny claim the pending
request atomically in the default cache store before they act; a second post
for the same `authToken`, parallel or later, is a 403. A validation error or
a failure that recorded nothing gives the claim back, so the user can post
again. Once the decision has committed the claim stays used, even if a
listener of `McpConsentApprovedEvent` or `McpConsentDeniedEvent` throws.

Both answer with a redirect to the client: the code (approve) or
`error=access_denied` (deny), with `state` and `iss`. An Inertia visit gets a
409 with `X-Inertia-Location`, so the browser leaves with a full page load.

An approval posted after `ConsentOptionsData::$consentVersion` changed (a deploy
or a policy change since the page was shown) answers 409 without a location
and drops the pending request: the user must start again and see the current
text before it is recorded as accepted.

## Evidence

Every decision writes one row in `oauth_consent_records`, with the consent
version, locale and resource of the page the user saw (cached with the pending
request when it was rendered): `approved` with the new grant id, or `denied` with `retention_until` set 90 days ahead
(`revoked_retention_days`). Approve also dispatches `McpConsentApprovedEvent`, deny
`McpConsentDeniedEvent`. The record includes explicit requested product scopes
alongside the wire scopes in `requested_scopes` and the approved product
scopes in `granted_scopes`.
