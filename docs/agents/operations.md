<!-- Generated from qiick-io/app-ui standards: do not edit, run the sync. -->

# Security, data and operations

Operations rules F19–F24, F26, F29–F34, F36–F38, F40–F42, F47, F54 and F56–F62 cover vulnerability reporting, secrets, migrations, backups, releases and their provenance, observability, privacy, browser requests, HSTS, the EU regulations a product must meet, identity and token standards, OpenTelemetry attribute naming, incident response and security verification. F25, F27, F28, F35 and F39 are in the conventions rules, F43–F46 in the repository rules.

- **F19 Security policy:** every repo has a `SECURITY.md` (supported versions, how to report, response time) and GitHub private vulnerability reporting switched on, because the policy sends reporters there.
- **F20 Secrets runbook:** every product has `docs/runbooks/secrets.md`: each secret of `.env.example` and each key file, where it lives, who rotates it, how, what the rotation breaks, and what to do after a leak.
- **F21 Expand / contract:** after the first stable release a schema change never breaks the code of the release before it. Add first (expand), move the data, switch the code, and drop or rename only in a later release (contract), with a `contract:` comment naming the release that stopped using the column.
- **F22 Backup and restore drill:** every product documents what is backed up and how to restore it in `docs/runbooks/backup.md`, and records a restore drill there before its first stable release and at least every quarter after it.
- **F23 Signed release tags:** the maintainer creates release tags locally with `git tag -s`; the release workflow runs `signed-tag / verified`, which fails unless GitHub shows the tag as Verified, and every publishing job needs it.
- **F24 Supply chain:** lock files committed in products; `composer audit` and `npm audit --omit=dev --audit-level=high` on every PR and every night; Dependabot for Composer, npm and GitHub Actions; every accepted advisory written down with a reason and a date; release artefacts (Docker images, archives) carry a build provenance attestation.
- **F26 Observability with Excubia:** every product requires `qiick/excubia-core` (not `--dev`), keeps an `excubia.json`, schedules `excubia:check` daily, and serves `/health/live` and `/health/ready`; pushing to an `excubia-app` is the operator's choice, configured only through `EXCUBIA_APP_URL` and `EXCUBIA_APP_TOKEN`.
- **F29 Privacy:** every product keeps `docs/privacy.md`: the personal data it stores (table and column), why, for how long, which processors and outbound destinations receive any of it, and how a person's data is exported and erased. No telemetry, ever, unless the operator turns it on.
- **F30 Runbooks:** every product keeps `docs/runbooks/deploy.md` (deploy, upgrade and rollback) and `docs/runbooks/incident.md` (first steps, who to tell, what to write down afterwards), next to the secrets and backup runbooks.
- **F56 HSTS:** every product sends `Strict-Transport-Security: max-age=31536000` in production over HTTPS, without `includeSubDomains` and without `preload` (decision 2026-12-15). Prefer the app header by default; a host-level header is acceptable when the app one is off, never both with different values.
- **F31 Security discovery:** every deployed product and the three marketing sites serve an RFC 9116 `/.well-known/security.txt` with a private reporting contact, an expiry within a year, `Preferred-Languages: en, it`, and a policy link.
- **F32 Code scanning:** public `qiick-io` repositories run CodeQL and OpenSSF Scorecard weekly and on pushes to `develop`. They use standard hosted runners, display a Scorecard badge and report to GitHub code scanning. PHP uses PHPStan at max and the existing checks.
- **F33 Release inventory:** every GitHub release attaches a CycloneDX SBOM. Release artefacts that already carry build provenance also carry an SBOM attestation.
- **F34 ASVS 5.0 L2:** every product uses `docs/asvs.md` as its security checklist. Record a status and evidence for every OWASP ASVS 5.0.0 Level 1 and Level 2 requirement, including why an item does not apply and which qiick package owns any inherited control.
- **F36 Build provenance (SLSA):** every repo's GitHub release calls `release-sbom.yml` from a job on `release: published` that grants `contents`, `id-token` and `attestations: write`; the workflow builds the SBOMs and a source archive from the signed tag in a read-only job, attests them in a job that only signs, publishes them in a job that only writes assets, and verifies the published copies with `gh attestation verify`.
- **F37 GDPR records, privacy by default and export** (_required before the first stable release_): `docs/privacy.md` also holds the **Records of processing** (GDPR Art. 30) and **Privacy by default** (Art. 25) sections, and a person's data is exported by one `<Package>Exporter` per package that mirrors its eraser, run by the product's export orchestrator, which serves the access (Art. 15) and portability (Art. 20) answers from it.
- **F38 EU Cyber Resilience Act** (_required before the first stable release_): `SECURITY.md` declares the support period (an end date per supported line) and a **Security updates** section (free, separate security releases, how users are told); every repo attaches an SBOM to its releases (F33, F36) and handles vulnerabilities as F19 and F41 say.
- **F57 CRA classification and Art. 14 reporting** (decision 2026-12-10): every public `GOVERNANCE.md` **Regulatory role** states the current non-commercial FOSS classification (natural-person publisher, nothing monetized in the EU), what still applies (vulnerability handling; contingent Art. 14 / Art. 24 reporting), and revisit triggers.
- **F40 AI Act and accessibility statements** (_required before the first stable release_): every product publishes `docs/accessibility-statement.md` (EAA / EN 301 549, from the WCAG 2.2 AA checks of the UI rules); a product with AI features also publishes `docs/ai-transparency.md` (EU AI Act Art. 50: what is AI-generated, which provider, what the operator must tell users).
- **F41 CVE for every advisory:** a published security advisory carries a CVE ID, assigned under the CVE counting rules by GitHub (a CNA) or the relevant CNA before the advisory is published; `SECURITY.md` says so, and the security-release procedure below has the step.
- **F42 OWASP API Top 10 and CWE Top 25:** every product keeps `docs/security-traceability.md`, one row per OWASP API Security Top 10 2023 risk and per 2025 CWE Top 25 weakness, with a status and the test or control that covers it.
- **F54 VEX next to the SBOM:** a release whose SBOM lists a component with a known advisory that does not affect the product publishes an [OpenVEX](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md) v0.2.0 document with a reviewed statement, attested on the same source archive as the SBOM. CSAF only on a downstream request. Pilot: excubia-app.
- **F58 OAuth 2.0 Security BCP (RFC 9700)** (decision 2026-12-10): OAuth servers and clients follow RFC 9700 (PKCE S256 with downgrade check, multi-issuer mix-up defence, exact redirect match, public-client refresh rotation, independent sender-constrained access-token recommendation, no bearer tokens in URI query).
- **F59 JWT BCP (RFC 8725)** (decision 2026-12-10): JWT issuers and verifiers follow RFC 8725 (reject `alg: none` on signed profiles, issuer-bound keys, mutually exclusive validation per JWT kind; distinct keys and explicit `typ` are options, not both mandatory).
- **F60 MCP authorization** (decision 2026-12-10): MCP servers, resources and clients follow the 2026-07-28 MCP authorization spec (including client issuer recording and authorization-response validation); CIMD on by default in `laravel-mcp-oauth` 1.0.
- **F61 OIDC RP-Initiated and Back-Channel Logout** (decision 2026-12-10): OP and RP implement RP-Initiated and Back-Channel Logout (confirmation when the hint is missing or mismatched; back-channel retry only on recoverable failures; optional front-channel per its own spec and F47).
- **F62 OpenTelemetry semantic conventions** (decision 2026-12-10): when telemetry is emitted (F29 opt-in off by default), use OTel conventions including scrubbed `url.full` on HTTP client spans, `http.route` when available, TraceId/SpanId on logs, and F10 privacy on attributes and exception messages.
- **F47 Third-party browser origins:** products self-host browser dependencies, including fonts, bundled libraries and Reverb. Each product commits `standards/third-party-origins.json` with a reason for every third-party origin the browser needs. Standards drift checks browser sources and CSP, and the same check runs on production CSS and JavaScript after the build.

With a `conventions` object in `qiick-standards.json`, the standards drift check runs the static checks of F19, F20, F22–F24, F26, F29, F30, F34, F36–F38, F40–F42 and F57; the checks of the rules marked _required before the first stable release_ fail once the CHANGELOG has one, and `--all` lists them before that. **F36–F45 and F57 are staged:** their findings are warnings until the repo lists the id in `conventions.adopted` (`"adopted": ["F36", "F41"]`), and errors for every repo from 2027-03-01, so a standards pin bump never fails on a convention it did not set out to adopt; `migrations-frozen / migrations-frozen` checks F21; `scripts/check-repo-settings.mjs` in app-ui checks that private vulnerability reporting is on and that every published advisory has a CVE ID (F41). An exception is a `conventions.divergences` entry like any other convention.

## F19 Security policy and private reporting

**Rule.** Every repo has `SECURITY.md` at its root (or in `.github/`) with three sections: **Supported versions** (which versions get security fixes), **Reporting a vulnerability** (GitHub private vulnerability reporting on the repo's Security tab, never a public issue; acknowledgement within 72 hours) and what the repo treats as critical. "Private vulnerability reporting" is on in the repo's settings. A fix ships as a patch release with a `Security` entry in the CHANGELOG and a GitHub security advisory; a finding that spans packages is coordinated in each repo's advisory. A repo without one starts from `standards/templates/SECURITY.md`.

**Why.** On 2026-11-25, 16 of the 19 repos had a `SECURITY.md` and almost all of them told reporters to use private vulnerability reporting, but it was switched on in three (excubia-app, externa-core, excubia-core): a reporter who followed the policy found no button and had only a public issue left. app-ui, externa-bruno and two starters had no policy at all.

**Checked by.** F19 in the conventions check: `SECURITY.md` exists and has the supported versions and reporting sections. `scripts/check-repo-settings.mjs`: private vulnerability reporting is enabled (`gh api repos/<repo>/private-vulnerability-reporting`).

**Exceptions.** A private repo (foruli-core) cannot receive outside reports; its policy names the maintainer as the only channel, and the setting check skips it.

## F20 Secrets runbook

**Rule.** Every product keeps `docs/runbooks/secrets.md` with one row per secret: every variable of `.env.example` whose name ends in `KEY`, `SECRET`, `TOKEN`, `PASSWORD` or `DSN` (optionally followed by `_ID`), and every key file (`storage/oauth-*.key`, signing keys in the database). Each row says where the value lives in production (never in git), what it protects, how to rotate it (the command, as `signaculum:rotate-signing-key`), what the rotation breaks (sessions, issued tokens, encrypted columns) and how often it is rotated. A last section, **After a leak**, gives the order: revoke or rotate, invalidate what the secret signed or encrypted, read the audit log for its use, write the incident down. `APP_KEY` is never rotated by replacing it: Laravel's `APP_PREVIOUS_KEYS` keeps old ciphertext readable while the new key takes over.

**Why.** On 2026-11-25 only signaculum-core (`docs/key-rotation-and-backup.md`) and laravel-http-basics (one secret, in its `SECURITY.md`) wrote down how to rotate a secret. The other products had rotation code (`RotateApiKeyAction`, `RotateProjectTokenAction`) but no page that lists their secrets, so after a leak the operator has to find them in the code under pressure, and a forgotten one stays valid.

**Checked by.** F20 (_app_): `docs/runbooks/secrets.md` exists, names every secret-like variable of `.env.example` and has an **After a leak** section.

**Exceptions.** A variable that only looks like a secret (`PUSHER_APP_KEY`, a public client id) is still listed, with "public, not a secret" as what it protects; the list stays complete and the check stays simple.

## F21 Expand / contract schema changes

**Rule.** Once migrations freeze, schema changes use new migrations (the migration contract in the code rules). After the first stable release, a release runs its migrations while the previous release's code may still serve requests (rolling deploys, queue workers that finish their jobs, a rollback), so no migration may break that code:

1. **Expand** (release N): add the new column or table, nullable or with a default; write both the old and the new place; backfill in chunks (a queued job or a `<app>:` command, not one `UPDATE` in the migration).
2. **Switch** (release N or N+1): read only the new place; stop writing the old one.
3. **Contract** (release N+1 or later, never the release that switched): drop or rename the old column or table. The migration's `up()` carries a comment `// contract: <column or table> unused since vX.Y.Z`, naming the released tag whose code no longer reads or writes it.

A type change (`->change()`) that only widens (a longer string, a bigger integer, nullable) breaks nothing and carries `// expand-safe: <why>` instead. A new `NOT NULL` column without a default is an expand step done wrong: add it nullable, backfill, then make it `NOT NULL` in a later release. Packages follow the same rule, because a product upgrades the package before it deploys its own code.

**Why.** The migration contract (decision of 2026-11-20) freezes released migrations, so a mistake can no longer be edited away after 1.0; and every qiick product is self-hosted with an upgrade command, so the window in which old code meets the new schema is the operator's whole deploy, not a second. A `dropColumn` in the same release as the code change turns that window into errors, and a rollback to the previous release into a broken app.

**Checked by.** `migrations-frozen / migrations-frozen` (`standards/scripts/migrations-frozen.sh`), once the repo has a stable tag: every migration added since the latest stable tag whose `up()` drops, renames or changes a column or table needs the `contract:` comment with a tag that exists and is not newer than the latest stable tag, or the `expand-safe:` comment (`standards/scripts/check-expand-contract.mjs`). Packages call the same workflow.

**Exceptions.** A table no released code ever used (created and dropped between two releases) needs no contract step; its migration carries `// contract: never released`. A deliberate breaking schema change in a new major version is a divergence with its upgrade notes.

## F22 Backup and restore drill

**Rule.** Every product keeps `docs/runbooks/backup.md` (written from `standards/templates/runbook-backup.md` when the repo adopts the conventions) with:

- **What is backed up:** the database, the storage disks with user files, the `.env` (with `APP_KEY`) and every key file, each with where the copy goes (off the application host), how often, how long it is kept, and how it is encrypted. A backup without `APP_KEY` cannot decrypt encrypted columns; it is kept apart from the database copy, never next to it.
- **Restore:** the steps in order, ending with the app's health check (`GET /health/ready`) and the commands that must not run after a restore (a key rotation that would retire the restored key).
- **Restore drills:** a table with one row per drill (`| Date | Version | Result | Time to restore |`): a real restore of a real backup into an empty environment, following the page, with what went wrong fixed on the page in the same PR.

The first drill is recorded before the first stable release; after it, at least one drill every 92 days.

**Why.** On 2026-11-25 signaculum-core and instituta-core documented their backups, and no product had ever recorded a restore. A backup that has never been restored is a hope: missing `APP_KEY`, a disk nobody listed, or a dump from the wrong database are found during the first restore, and the first restore should not be the incident.

**Checked by.** F22 (_app_): `docs/runbooks/backup.md` exists with the three sections; once the CHANGELOG has a stable release, the newest drill is at most 92 days old.

**Exceptions.** None. A product without a production installation still records the drill against its demo or test data before 1.0.

## F23 Signed release tags

**Rule.** The maintainer creates every release tag on their own machine, signed: `git tag -s vX.Y.Z -m vX.Y.Z <merge commit>` with a GPG or SSH key registered on GitHub as a signing key (`git config tag.gpgSign true` makes every annotated tag signed), then pushes it. A tag created in the GitHub UI, by `gh release create` on a missing tag, or by an agent is not signed and fails. Every repo that tags releases has a workflow on `push: tags: ['v*']` that calls the reusable `signed-tag.yml` with the job id `signed-tag`; the check `signed-tag / verified` fails unless the tag is an annotated tag that GitHub shows as **Verified**. Every job that publishes from the tag (GitHub Release, Docker image, package) `needs: signed-tag`.

```yaml
on:
    push:
        tags: ['v*']

jobs:
    signed-tag:
        uses: qiick-io/app-ui/.github/workflows/signed-tag.yml@<sha> # vX.Y.Z
    docker-image:
        needs: signed-tag
        # …
```

**Why.** On 2026-11-25 every release tag of the fleet was a lightweight tag: it carries no signature, so nothing proves that the maintainer, and not a leaked token or a compromised account, chose that commit for the release. The `release tags: immutable` ruleset stops a tag from moving after it is pushed; the signature proves who pushed it. Composer and Packagist install by tag, so the tag is the release.

**Checked by.** `signed-tag / verified` on every tag push (the reusable workflow reads `gh api repos/<repo>/git/tags/<sha>` and its `verification`). F23 in the conventions check: the repo's workflows call `signed-tag.yml`.

**Exceptions.** Tags pushed before 2026-11-25 stay as they are (immutable); the rule starts with the next release of each repo.

## F24 Supply chain

**Rule.**

- **Lock files:** a product commits `composer.lock` and its npm lock file and installs from them in CI (`composer install`, `npm ci`). A package commits neither, because the product's lock decides; its CI tests both ends (`lowest` and `stable`, the package matrix).
- **Audits:** every PHP repo runs `composer audit` and every repo with a `package.json` runs `npm audit --omit=dev --audit-level=high` on every pull request and on the nightly run, failing on an advisory. An advisory that does not apply (the vulnerable function is never called, no fix exists yet) is accepted in `composer.json` `config.audit.ignore` with its reason, or for npm in `docs/dependencies.md`, with the date to look again; an acceptance without a reason is a finding.
- **Dependabot:** `.github/dependabot.yml` covers `composer`, `npm` (where there is a `package.json`), `docker` (where the product builds an image) and `github-actions`. Use the fleet's weekly minor and patch groups. The `github-actions` entry ignores `qiick-io/app-ui*` so the standards sync owns the reusable workflow pins. Security updates are on in the repo settings. [Dependabot template](https://github.com/qiick-io/app-ui/blob/develop/standards/templates/dependabot.yml)
- **New dependencies** need the maintainer's OK and a row in the dependency register (the dependency rules); actions are pinned by SHA (F15).
- **Provenance:** a workflow that publishes a Docker image or a release archive attests it with `actions/attest-build-provenance`, so an operator can check with `gh attestation verify` that the artefact was built by the repo's workflow from the signed tag (F23).

**Why.** On 2026-11-25 `composer audit` ran in six of the eight packages and in one product (externa-core); `npm audit` only in externa-core, although every product ships a frontend; Dependabot was configured in eight of the nineteen repos; no workflow attested what it built. The products are what operators install, so the products are where an unaudited dependency reaches a server.

**Checked by.** F24 in the conventions check: a PHP repo's workflows run `composer audit`, a repo with `package.json` runs `npm audit` (or `pnpm audit`), `.github/dependabot.yml` lists `github-actions` and the repo's package ecosystems, a product has `composer.lock`, and a workflow that pushes an image (`docker/build-push-action` with `push: true`) also runs `attest-build-provenance`.

**Exceptions.** A repo without a release artefact (packages: Packagist builds from the tag) needs no attestation.

## F26 Observability with Excubia

**Rule.** Every product watches itself with Excubia, the fleet's own health check:

- `qiick/excubia-core` in `require` (not `require-dev`), with an `excubia.json` at the repo root that says which checks apply and leaves `app`, `runtime` and `exceptions` off: the operator turns them on.
- `excubia:check` is scheduled daily with `onOneServer()`, so the stored result is fresh for the health endpoint and the upgrade command.
- `GET /health/live` and `GET /health/ready` (the backend rules) answer outside auth; the Excubia health endpoint (`excubia/health`, Oh Dear format) is optional and needs `EXCUBIA_HEALTH_SECRET`.
- An operator who runs an `excubia-app` sets `EXCUBIA_APP_URL` and `EXCUBIA_APP_TOKEN` in the environment (never in `excubia.json`: the token is a secret, F20) and turns on `runtime` and `exceptions`; exceptions are masked by Excubia before they leave.
- Logs follow F10 (structured, same keys, no personal data), so a pushed exception carries `request_id` and nothing personal.

**Dependency readiness reports.** Excubia's headline counts findings for locked direct production Composer requirements. Show development-only findings as the difference from a full-scope scan of the same commit, using the same collector build, planning target, and expanded Packagist metadata capture. Report the commit or lock hash, collector revision, target (Laravel `14.0.0` for the Laravel 13 cohort), metadata timestamp, scope, hard count, prerelease-only count, and unchecked count. Compare raw findings and display operational dismissals separately. An unavailable source or missing target is unknown. Use a Composer dry-run solve of the full dependency graph in both scopes to gate the upgrade once a stable target exists.

**Why.** On 2026-11-25 only excubia-app required `qiick/excubia-core`; the other products had health routes but nothing that checks their own posture (debug mode, caches, failed jobs, end-of-life PHP, vulnerable lock files) after install. The fleet already has the tool; each product finding out on its own that its scheduler stopped is the gap.

**Checked by.** F26 (_app_): `composer.json` requires `qiick/excubia-core`, `excubia.json` exists and has no `app.token`, the schedule runs `excubia:check` (or `excubia:push`), and `routes/health.php` (or the routes) serve `health/live` and `health/ready`.

**Exceptions.** excubia-app is Excubia's own dashboard: it requires the package like any product, and its `app.url` may point at itself.

## F29 Privacy

**Rule.** Every product keeps `docs/privacy.md` (from `standards/templates/privacy.md`) with:

- **Personal data:** a table of every table and column that holds personal data (name, email, IP address, user agent, free text a person typed, files they uploaded), with the purpose and the retention (F9: the prune command, or "until the account is erased").
- **Processors and outbound destinations:** every service that receives any of it (mail provider, storage, an AI provider, an OIDC provider, a webhook target the operator configures), and what it receives.
- **Export and erasure:** how a person's data is exported (format, command or screen) and erased, and what is kept after erasure and why (the activity log, anonymised).
- **Telemetry:** none by default. A feature that sends anything off the server is off until the operator turns it on, and this page names it.

A PR that adds a column or an outbound call with personal data updates the page in the same PR.

**Why.** On 2026-11-25 no product had a privacy page, although every one stores emails, IP addresses (the activity log adds `ip` and `user_agent` to every entry, the backend rules) and user content, and several send data to AI providers and mail services that the operator chooses. An operator who must answer a data protection request, or write their own record of processing, has to read the code today.

**Checked by.** F29 (_app_): `docs/privacy.md` exists with the four sections. Whether it is complete is a review question; the logging check (F10) keeps personal data out of logs.

**Exceptions.** None.

## F30 Runbooks

**Rule.** Every product keeps its runbooks in `docs/runbooks/`, written for the operator at 3 a.m.: commands to copy, in order, and what each one's success looks like.

- `deploy.md`: the deploy and upgrade steps (`<app>:upgrade`, migrations, cache rebuild, queue restart), what to check after (`/health/ready`, `excubia:check`), and a **Rollback** section: the previous release's code against the current schema (expand / contract makes that safe, F21), and the restore (`backup.md`) when it is not.
- `incident.md`: the **First steps** (maintenance mode or not, where the logs are, how to stop a runaway queue), who to tell and how (a security incident follows `SECURITY.md`; Art. 14 reporting follows F57 / `GOVERNANCE.md`), and **After the incident**: a dated entry in the page's log with cause, impact and the PR that fixes the cause.
- `secrets.md` (F20) and `backup.md` (F22).

A runbook step that turned out wrong during a real deploy or incident is corrected in the next PR.

**Why.** On 2026-11-25 no repo had a runbook directory: deploy and upgrade steps were spread over READMEs and `docs/upgrade.md` pages, and no product said how to roll back or what to do first in an incident. Every qiick product is self-hosted, so the operator, not the maintainer, is the one who needs the page.

**Checked by.** F30 (_app_): `docs/runbooks/deploy.md` with a **Rollback** section and `docs/runbooks/incident.md` with **First steps** and **After the incident**. Adopting the conventions writes all four runbooks from `standards/templates/`.

## F56 HTTP Strict Transport Security

**Rule.** Every product answers production HTTPS with exactly:

```http
Strict-Transport-Security: max-age=31536000
```

One year (`31536000` seconds). No `includeSubDomains`. No `preload`. Set the header in the app by default so any host that terminates TLS in front of the app still gets HSTS (products on `qiick/laravel-http-basics` use `config/http-basics.php` → `security.hsts.max_age_seconds`; products with their own `SetSecurityHeadersMiddleware` send the same value on secure requests). A host-level header (Laravel Cloud response headers, the reverse proxy, Cloudflare) is acceptable when the app header is off (`max_age_seconds` `0`, or the middleware never sets HSTS). Never send the header from both layers with different values. `preload` is a one-way choice for the whole domain: only the maintainer decides it.

Send HSTS only on requests the app (or host) treats as HTTPS. Behind a TLS proxy that means trusted proxies (`TRUSTED_PROXIES`, or the platform's built-in trust such as Laravel Cloud). Document the chosen layer in `docs/runbooks/deploy.md` when the product relies on the host instead of the app.

**Why.** Excubia already sends one-year HSTS from the app (merged in excubia-app #742). Instituta production reached the same value through a Laravel Cloud response header because its config left HSTS to the proxy. The old standards pack said HSTS belonged only on the reverse proxy, so self-hosted and app-only installs could ship without it. Luca approved one year without preload on 2026-12-15 ([ADR](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0001-hsts-one-year-without-preload.md)).

**Checked by.** Review and the product's security-header feature test: on an HTTPS request the response carries `Strict-Transport-Security: max-age=31536000` when the app owns the header, or the deploy runbook names the host-level setting when the app leaves it off. ASVS rows that cover HSTS cite this rule. No static conventions check yet: host-level compliance is not visible in the git tree.

**Exceptions.** Local and non-TLS installs send no HSTS. A product that must use a different max-age or directives writes a `conventions.divergences` entry for F56 with reason, decision and `review_by`. Adding `preload` or `includeSubDomains` needs an explicit maintainer decision, not a divergence alone.

## F31 Security discovery

Serve `/.well-known/security.txt` over HTTPS with `Content-Type: text/plain; charset=utf-8`. Keep it in the deployment's public files, reachable before authentication, locale redirects and catch-all routes. Public repositories use the repository's `https://github.com/qiick-io/<repo>/security/advisories/new` for `Contact` and an HTTPS link to its `SECURITY.md` for `Policy`. Use a UTC RFC 3339 timestamp for `Expires`, at most 365 days out, and renew it as a source change. Set `Preferred-Languages: en, it`. See [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116.html).

The three sites with private source repositories, `qiick-website`, `qiick-docs`, and `lucagiardi-website`, use the public app-ui repository's private reporting form and the Websites section of its `SECURITY.md`.

TODO: Add a `security@` mailbox as a second `Contact` once the maintainer sets it up.

**Checked by.** `fleet-security-check.yml` validates the source file and policy, fails on expired or invalid dates, and emits a warning when 30 days or less remain. Run it on pull requests and weekly. Verify the deployed URL by requesting it anonymously and checking for status 200, the UTF-8 content type and the reporting contact. GitHub's [private reporting form](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository) needs the maintainer to enable it on the public repository.

## F32 Code scanning

Call the pinned `codeql.yml` and `scorecard.yml` reusable workflows on pushes to `develop` and weekly. CodeQL analyzes `actions` and `javascript-typescript` where there is JavaScript or TypeScript source. CodeQL [does not support PHP](https://docs.github.com/en/code-security/tutorials/customize-code-scanning/prepare-code-for-analysis). Packages gate on PHPStan at `max` and retain their existing checks. Apps keep their existing PHPStan gate and run a separate advisory `max` pass until they can enforce that level.

Pin every app-ui reusable workflow to a full commit SHA reachable from app-ui's `develop`, `main`, or a published tag. Use that same SHA for any `standards-ref` input. After a squash merge, use the squash commit from the target branch. A pin to the pull request head can stop resolving when GitHub deletes the source branch.

Upload the Scorecard SARIF to GitHub code scanning. OpenSSF Scorecard rejects any push outside the repository's default branch, so `scorecard.yml` skips those runs; the weekly schedule and pushes to the default branch still produce SARIF. Scorecard publishes badge data from the default branch, so include pushes to `main` when it is the default branch. Add the [official Scorecard badge](https://github.com/ossf/scorecard-action#scorecard-badge) to the README. Keep both scans outside the required checks. Use standard GitHub-hosted Ubuntu runners on public `qiick-io` repositories only. Private repositories and the marketing sites are outside F32.

**Checked by.** `fleet-security-check.yml` verifies the public repository's scanner calls, triggers and README badge. The workflow runs show whether GitHub accepted the SARIF and Scorecard published the badge data.

## F33 CycloneDX release inventory

Call `release-sbom.yml` from the GitHub release workflow on `release: published`. It verifies the release tag (F23), checks out the tagged source and attaches `composer.cdx.json` for the Composer project, `npm.cdx.json` for the npm project, or both. Use [cyclonedx/cyclonedx-php-composer](https://github.com/CycloneDX/cyclonedx-php-composer) and [@cyclonedx/cyclonedx-npm](https://github.com/CycloneDX/cyclonedx-node-npm) with pinned versions. Products use the release locks. Libraries without a Composer lock record a release-time production resolution of their manifest.

For an artefact that already has build provenance, also use [`actions/attest-sbom`](https://github.com/actions/attest-sbom) on the same artefact path or digest and the matching CycloneDX JSON. Keep the attestation step next to the provenance step and grant `id-token: write` and `attestations: write` to that job. The maintainer continues to create the tag and publish the GitHub release.

**Checked by.** `fleet-security-check.yml` checks the caller and looks for an SBOM attestation alongside an existing build provenance action. The release job fails if no production inventory can be generated or uploaded.

**Exceptions.** None.

## F54 VEX next to the SBOM

**Rule.** The SBOM (F33) says which components a release contains; a scanner run on it reports every advisory of those components, including ones the product never reaches. A VEX document says, per advisory, whether the release is affected. The fleet format is **OpenVEX v0.2.0** (decision 2026-12-10); a CSAF VEX profile document is produced only when a downstream user asks for one.

- **Source.** The repo keeps the reviewed statements in `security/vex-statements.json`: per statement the advisory (`name` plus `aliases`, the GHSA and the CVE when one exists), the affected component as a Composer or npm package name, the `status`, the machine-readable `justification` label, an `impact_statement` with the evidence a reviewer can check, and `reviewed_on`. Only the maintainer's review adds or changes a statement.
- **Statuses.** `not_affected` needs a justification label from the spec (`component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`); `affected` needs an `action_statement`; `under_investigation` and `fixed` need nothing more. An advisory the product is affected by is handled as a security release (F41), not hidden in a VEX.
- **Release document.** At release, the generator writes `<repo>-<tag>.openvex.json`: `@context` `https://openvex.dev/ns/v0.2.0`, `@id` the asset's download URL, `author` the organisation, `timestamp` the tagged commit's time in UTC (so a rerun builds the same bytes), and one product `pkg:github/qiick-io/<repo>@<tag>` whose subcomponent is the package at its version in the release lock. It fails when a statement's package is not in the lock (a stale statement) or a status lacks its required field.
- **Attestation.** The document is attested with `actions/attest` (`predicate-type: https://openvex.dev/ns/v0.2.0`) on the source archive that `release-sbom.yml` published and attested, uploaded next to the SBOMs, and verified with `gh attestation verify --predicate-type https://openvex.dev/ns/v0.2.0`.

**Why.** Approved with the general standards on 2026-12-10: the audit found SBOMs on the releases but no machine-readable statement of which advisories matter, so every consumer re-triaged the same framework advisories by hand.

**Checked by.** The pilot release job in excubia-app (`security-release.yml`, job `release-vex`) and its generator test. Once the pilot has shipped one release, the generator moves into `release-sbom.yml`, behind the presence of `security/vex-statements.json`.

**Exceptions.** A repo with no reviewed statement publishes no VEX.

## F34 ASVS 5.0 L2

**Rule.** Use [OWASP ASVS 5.0.0](https://asvs.owasp.org/downloads/) Level 2 as the single product security checklist. Start from the [ASVS register template](https://github.com/qiick-io/app-ui/blob/develop/standards/templates/asvs.md) and keep one row per Level 1 and Level 2 requirement with its versioned OWASP ID. Keep an out-of-scope row with the reason it does not apply. Review affected rows when a surface, runtime setting, dependency or supporting test changes.

Record **Met** when evidence covers the entire requirement, **Partial** when evidence covers part of it, **Not applicable** when the relevant feature or architecture is out of scope, and **Gap** when the requirement lacks a substantiated control. Cite the test name, source file or deployment setting and describe what it proves or what remains to verify. Track each Gap with a GitHub issue titled `[asvs]` and link it in the row. Follow F19 for sensitive details and use a public issue only for safe remediation tracking. A filled register records the current assessment and can contain open gaps.

**Mapping F12.** Map the properties and covering tests in a package's `docs/security-checklist.md` to the corresponding ASVS requirement IDs. Confirm the installed version and that the product's runtime configuration and call sites use the tested path. Name the Composer package in the **Owner package** column and link to its versioned F12 row or named test, along with any product evidence. A package entry can support several ASVS rows, and a row can inherit evidence from multiple packages. Keep **Partial** if the inherited evidence covers only part of the product requirement.

**Checked by.** F34 (_app_) in standards drift checks for `docs/asvs.md`, complete and unique Level 1 and Level 2 IDs, a supported status and non-empty evidence in every row, and an issue reference in every Gap row. Use a GitHub issue URL or a local `#123` reference. Review verifies the issue prefix and whether the evidence and scope justify the status.

## F36 Build provenance (SLSA)

**Rule.** Every repo's GitHub release workflow calls the reusable `release-sbom.yml` on `release: published` (F33). The **job that calls it** grants `contents: write`, `id-token: write` and `attestations: write`: a reusable workflow cannot raise its caller's permissions, and a grant on another job does not reach it.

```yaml
on:
    release:
        types: [published]

jobs:
    release-sbom:
        uses: qiick-io/app-ui/.github/workflows/release-sbom.yml@<sha> # vX.Y.Z
        permissions:
            contents: write
            id-token: write
            attestations: write
```

After the signed tag check (F23) the workflow runs three jobs, each with only what it needs:

1. **`inventory`** (`contents: read`, no OIDC token): generates the CycloneDX inventories with the pinned Composer and npm tools and builds `<repo>-<tag>.tar.gz` with `git archive` from the tag. The dependency tooling never sees a write or signing permission.
2. **`attest`** (`id-token: write`, `attestations: write`): signs the files it downloads with [`actions/attest`](https://github.com/actions/attest): [SLSA build provenance](https://slsa.dev/spec/v1.0/provenance) for the archive and every inventory, and one SBOM attestation per inventory bound to the archive.
3. **`publish`** (`contents: write`): uploads each file unless the release already has an asset of that name with the **same SHA-256**; an asset with other bytes fails the job (delete it and rerun). It then downloads every asset back, compares it byte for byte, runs `gh attestation verify` on the downloaded copy with the signer workflow, the tag and its commit, and checks that each inventory is exactly the predicate of an SBOM attestation on the archive. Each inventory gets a serial number derived from repo, tag and file (`actions/attest` requires one, and `--output-reproducible` leaves it out), so a rerun builds the same bytes.

A workflow that publishes something else (a Docker image, F24) attests that artefact the same way in its own job. The signing certificate names the reusable workflow in app-ui, not the calling repo, so every verification passes `--signer-workflow`; with `--repo` alone, `gh` expects the caller to be the signer and rejects a correct attestation. An operator verifies a download with:

```bash
gh attestation verify <repo>-vX.Y.Z.tar.gz --repo qiick-io/<repo> \
    --signer-workflow qiick-io/app-ui/.github/workflows/release-sbom.yml --source-ref refs/tags/vX.Y.Z
gh attestation verify <repo>-vX.Y.Z.tar.gz --repo qiick-io/<repo> \
    --signer-workflow qiick-io/app-ui/.github/workflows/release-sbom.yml --source-ref refs/tags/vX.Y.Z \
    --predicate-type https://cyclonedx.org/bom
```

The `published` event fires after the release is public, so for a few minutes a release has no inventory yet, and a failed run leaves it without one until it is rerun; the run never leaves stale bytes behind. Repos do not use GitHub's immutable releases (which reject assets added after publishing); turning them on means publishing from a draft first, a change to this rule. A release created with a workflow's own `GITHUB_TOKEN` starts no `release` workflow: the maintainer publishes releases with their own account (the release rules).

**Why.** On 2026-11-29 no workflow in the fleet attested anything: `release-sbom.yml` attached inventories that nothing tied to the code, and F24 asked for provenance only where an image is pushed. Packagist installs from the tag, so the archive of the signed tag is what a self-hosted operator runs; provenance proves that this repo's workflow built it from that tag, and the SBOM attestation proves which dependencies the inventory belongs to. `actions/attest` is the upstream action for both modes (`attest-build-provenance` v4 and `attest-sbom` are wrappers over it). The review of the first version split the jobs so that third-party tooling never runs next to a signing token, and made a rerun compare digests instead of names.

**Checked by.** F36 in the conventions check, on the exact caller job: its workflow runs on `release: types: [published]`, and its own `permissions` (or the workflow's, when the job has none) grant the three writes. F24 and `fleet-security-check.yml` (F33) read attestation steps one by one: `actions/attest` with `sbom-path` is an SBOM attestation, without it provenance.

**Exceptions.** A private repository cannot attest on the fleet's GitHub plan (artifact attestations need GitHub Enterprise Cloud there); it diverges F36 with that reason.

## F37 GDPR records of processing, privacy by default and data export

_Required before the first stable release_ (the fleet's definition: the first CHANGELOG version without a pre-release suffix, `0.8.0` included).

**Rule.** `docs/privacy.md` (F29, from `standards/templates/privacy.md`) also has:

- **Records of processing:** the GDPR Art. 30 record the operator, as controller, copies into their own: each processing activity with its purpose, legal basis (Art. 6), categories of people and data, recipients, transfers outside the EEA and the retention. The page describes the product; the operator fills the organisation's own columns.
- **Privacy by default:** what the product does out of the box (Art. 25): which optional processing is off until the operator turns it on, which fields are optional, the shortest retention the product allows, and that nothing leaves the server unless configured (the telemetry section).
- **Export and erasure:** the export next to the erasure: the screen or `<app>:export-personal-data` command, the format (JSON, UTF-8, one object per package) and what is left out and why. The two rights differ, and the page says which data serves which: **access** (Art. 15) covers all the personal data the product holds about the person, with the purposes, recipients and retention this page lists; **portability** (Art. 20) covers only the data the person provided, processed by automated means on consent or contract, in a machine-readable format. The export marks each store as `provided` (portable) or `observed` (access only); the operator decides what to disclose for each request.

The export **mirrors the erasure contract** (the erasure rules), so the eraser's store list is the inventory both read: every package with a `<Package>Eraser` ships `final class Qiick\<Package>\Export\<Package>Exporter` with

```php
/** @api GDPR Art. 15 / 20 export of one person's data held by this package. */
public function export(
    string $userId,
    string $userPublicId,
    array $publicIds = [],        // list<string>, the same trust boundary as the eraser's
    ?string $organisationId = null,
): array;                         // array<string, array{basis: 'provided'|'observed', rows: list<array<string, scalar|null>>}>: store => rows (a row may carry its own 'basis')
```

The store names are exactly the eraser's (`ErasureReport`), never sub-stores. A store that mixes data the person provided with data the package observed takes `observed`, the conservative floor, and each row carries its own `basis` (`provided` or `observed`), which overrides the store's: an API key, for example, exports a `provided` row (its name, scopes and limits) and an `observed` row (its usage and lifecycle stamps). A row without `basis` has the store's.

It resolves from the container without arguments, reads the same stores the eraser writes (the store names of `ErasureReport`), writes nothing, logs nothing personal, decrypts what the person may read, leaves out secrets (password hashes, token hashes, keys) and returns plain JSON-encodable values. The product's export orchestrator calls every exporter, adds its own tables, and returns one document `{"product": …, "exported_at": "<RFC 3339 UTC>", "packages": {"<package>": {…}}}`; the action is audited like the erasure, without the content.

**Why.** On 2026-11-29 only excubia-app had a privacy page, and its export section said "There is no self-service export yet"; the erasers existed in every package (E1–E14) but nothing could answer an access request. An operator must answer one within a month (Art. 12(3)), and must keep a record of processing (Art. 30) that they can only write from what the product tells them. The same per-package shape as the erasers means the same stores are covered by both, and a new store missing from the export shows up next to its eraser.

**Checked by.** F37, once the CHANGELOG has a stable release: _app_ `docs/privacy.md` has **Records of processing** and **Privacy by default**; _package_ a `src/Erasure/*Eraser.php` has a matching `src/Export/*Exporter.php`, and a test runs the exporter next to its eraser. That test, the repo's export conformance test, proves the exporter returns exactly the eraser's store names, a `basis` on every store, `provided` or `observed` on every row that sets one, JSON scalars only, no secrets, and no writes.

**Exceptions.** A package that stores no personal data has no eraser and needs no exporter.

## F38 EU Cyber Resilience Act

_Required before the first stable release_ (the fleet's definition: the first CHANGELOG version without a pre-release suffix, `0.8.0` included).

**Rule.** Regulation (EU) 2024/2847 (CRA) asks a manufacturer of a product with digital elements to declare how long it gets security updates, to keep an SBOM, to handle vulnerabilities and to ship fixes without delay and free of charge. Each repo:

- **Support period:** the `SECURITY.md` **Supported versions** table gives an end date (`YYYY-MM-DD`) for every supported release line. The maintainer sets it when the line ships, following Art. 13(8) (at least five years, unless the product is expected to be in use for less, with the reason written next to the date), and never shortens it.
- **Security updates:** a `SECURITY.md` section with that name says that fixes ship as separate security releases (a patch on every supported line, never bundled with features), free of charge, announced in a GitHub security advisory with a CVE ID (F41) and a `Security` CHANGELOG entry, and how operators are told (repository watch on releases and advisories, Dependabot alerts for Composer and npm).
- **SBOM:** every release attaches a CycloneDX inventory with provenance (F33, F36).
- **Vulnerability handling:** reports go through private vulnerability reporting (F19), and the security-release procedure (F41) runs from triage to the published advisory. An actively exploited vulnerability or a severe incident is reported as Art. 14 requires when the manufacturer regime applies (an early warning within 24 hours; the final vulnerability report clock starts when a corrective or mitigating measure is available), an obligation that applies from 2026-09-11; the incident runbook (F30) and F57 name who does it.

**Why.** The CRA applies in general from 2027-12-11 (Art. 71); the reporting obligations of Art. 14 from 2026-09-11, and the rules on conformity assessment bodies (Chapter IV) from 2026-06-11. It covers products with digital elements placed on the EU market from then on, whatever their version number: the "first stable release" gate is the fleet's own deadline for having the policy written, not the legal trigger. On 2026-11-29 every `SECURITY.md` listed supported versions without an end date, app-ui and externa-core attached no SBOM, and no page said how fixes reach operators.

**Checked by.** F38, once the CHANGELOG has a stable release: every row of the **Supported versions** table whose second column starts with "Yes" has a valid calendar date (`YYYY-MM-DD`), and `SECURITY.md` has a **Security updates** section. F36 checks the SBOM caller; F19 and F41 the reporting and the CVE. F57 checks the classification and reporting owner in `GOVERNANCE.md`.

**Exceptions.** The CRA regime that applies to a repo (commercial product, open-source steward under Art. 24, or component) is recorded under F57. Every repo still follows F38's support period, security updates, SBOM and vulnerability handling so products can rely on their components.

## F57 CRA classification and Art. 14 reporting

**Rule.** Every public repo's `GOVERNANCE.md` is fleet policy for that repository. It has a **Regulatory role** section that records, in public wording:

1. **Current classification.** The outcome under Regulation (EU) 2024/2847 for the current distribution, not an open menu. The fleet default (decision 2026-12-10): the publisher is a natural person and nothing is monetized in the EU, so releases are **non-commercial free and open-source software outside the CRA product-on-the-market scope** (Art. 2(1), Art. 3(23) and recital 18). Art. 3(14) requires a legal person to be an open-source steward, so the steward regime does not apply while the publisher remains a natural person. Say so explicitly.
2. **Reporting owner.** Vulnerability handling under F19, F38 and F41 continues regardless of classification. If a release enters the manufacturer regime, the repository maintainer owns Art. 14 reporting (no deputy yet). Send the early warning and notification to the coordinating CSIRT and ENISA through the Single Reporting Platform without undue delay and no later than 24 and 72 hours after awareness, respectively. Submit the final vulnerability report within 14 days after a corrective or mitigating measure is **available**, and the final incident report within one month after the 72-hour notification. From 2027-12-11, Art. 24(3) applies Art. 14(1) to an open-source steward to the extent it participates in product development. Art. 14(3) and (8) apply to severe incidents affecting systems the steward provides for that development, including the duty to notify affected users where applicable. Record who coordinates reporting if that regime applies.
3. **Revisit triggers.** Revisit when anything is monetized in the EU, when paid EU distribution starts, or when a legal entity is created for the publisher (incorporation).

Copy the filled section from `standards/templates/GOVERNANCE.md` unless a repo has a different, written basis.

**Why.** The 2026-12-10 general standards review found `SECURITY.md` and incident runbooks, but no public governance page stated the non-commercial outcome or who would report under Art. 14 if a product entered scope.

**Checked by.** F57 in the conventions check (staged: warnings until listed in `conventions.adopted`, or until 2027-03-01). Use a **Regulatory role** ATX heading and the **Current classification**, **Reporting owner** and **Revisit triggers** ATX subheadings below it. Each field needs visible content. Comments and fenced examples do not count, and placeholders such as `TBD` fail the check. Review the classification, reporting assignment and triggers against the repository's circumstances. A missing `GOVERNANCE.md` is an F57 finding as well as F43's, so a private repository can diverge both.

**Exceptions.** A private repository diverges F43 and F57 together (reason, decision, `review_by`) when it has no public `GOVERNANCE.md`, and still keeps the same three points somewhere the maintainer can find under pressure.

## F40 AI Act transparency and accessibility statements

_Required before the first stable release_ (the fleet's definition: the first CHANGELOG version without a pre-release suffix, `0.8.0` included).

**Rule.** Every product publishes two statements from `standards/templates/`, linked from its README and its UI's help or footer:

- `docs/accessibility-statement.md` (`accessibility-statement.md`): the European Accessibility Act (Directive (EU) 2019/882) applies to the categories of products and consumer services its Art. 2 lists (an operator decides whether their use of the product is one). [EN 301 549](https://www.etsi.org/standards/get-standards?search=EN+301+549) V3.2.1 is the version harmonised under the Web Accessibility Directive, and its web clauses (chapter 9) are WCAG 2.1 AA; the Commission expects the updated V4.1.1 to cover the EAA once it is cited in the Official Journal. Which version a statement cites, and whether the Act applies, is a legal review question. WCAG 2.2 AA is the fleet's design target (the UI rules); the automated checks find regressions but cannot establish conformance on their own, so the statement reports what was tested and how. Sections **Conformance status**, **Known limitations** (each with its issue), **How it was tested** (the `ui-quality` axe and contrast checks, browser tests in light and dark, the manual review) and **Feedback** (how to report a barrier and the response time). Reviewed at every minor release.
- `docs/ai-transparency.md` (`ai-transparency.md`), when the product has AI features (`app/Ai/`, or a Composer requirement on `laravel/ai`, `prism-php/prism` or an `openai-php/*` client): the EU AI Act (Regulation (EU) 2024/1689) Art. 50 transparency obligations. Art. 50(1) and (2) bind the **provider** of the AI system: design it so people know they are interacting with AI, and mark synthetic output in a machine-readable, detectable way where that paragraph applies. Art. 50(3) and (4) bind the **deployer** (the operator) for emotion recognition, biometric categorisation, deep fakes and published text. Who is the provider of a qiick AI feature (the maintainer, the model vendor, the operator who configures it) is the maintainer's legal decision, recorded on the page. Sections **AI features** (each feature, what it does, the risk category the maintainer assessed), **Providers and data** (the model provider the operator configures, what is sent, cross-reference to the privacy page), **How users are told** (the `ai` token set and AI registry components label AI output in the UI, and how machine-readable marking is done or why it does not apply; a visual style alone does not meet Art. 50(2)) and **Operator duties** (the deployer duties of Art. 50(3) and (4) that may apply, and when human review is required).

**Why.** On 2026-11-29 no product had either statement. The EAA applies to services provided to consumers from 2025-06-28, and the AI Act's Art. 50 transparency obligations from 2026-08-02. The UI rules set WCAG 2.2 AA as the design target and check regressions automatically, and they label AI output with the `ai` tokens; neither is a conformance claim. The statements are what an operator shows a user, a customer or a market surveillance authority, with what was tested and what is known to fall short, and the operator cannot write them without the product's own account.

**Checked by.** F40 (_app_), once the CHANGELOG has a stable release: `docs/accessibility-statement.md` with its four sections, and with AI features `docs/ai-transparency.md` with its four sections.

**Exceptions.** A product without a UI writes **Conformance status** as "no user interface" and keeps the page, so the operator has the answer in writing.

## F41 CVE for every security advisory

**Rule.** Every fix of a vulnerability follows this procedure, the qiick reading of ISO/IEC 29147 (disclosure) and ISO/IEC 30111 (handling):

1. **Acknowledge** the private report within 72 hours (F19) and agree a disclosure date with the reporter.
2. **Draft the advisory** on the repo's Security tab from the report: affected and patched versions, severity (CVSS 4.0), the CWE, credit to the reporter.
3. **Request a CVE** on the draft advisory (**Request CVE**): GitHub is a CVE Numbering Authority for public repositories. The [CNA counting rules](https://www.cve.org/ResourcesSupport/AllResources/CNARules/) decide how many IDs: one per independently fixable vulnerability, so a flaw in a shared package that several products inherit gets one CVE, listed as affecting each product in the advisory (GitHub supports several affected packages and an existing CVE ID). Coordinate with the CNA that owns an affected upstream component, and use another CNA (MITRE as CNA of last resort) for a private repository, where GitHub cannot assign one. The advisory is not published until the ID is assigned.
4. **Fix in the advisory's temporary private fork**, with a test that fails without the fix, then merge and release a patch on every supported line (F38) with a `Security` CHANGELOG entry naming the CVE.
5. **Publish the advisory** with the release, so the CVE, the GitHub Advisory Database and Dependabot alerts reach every operator; tell the reporter.
6. **Write down** the timeline (report, acknowledgement, fix, release, publication) in the advisory's description, and a severe or actively exploited issue in the incident log (F30).

`SECURITY.md` says that every published advisory carries a CVE ID.

**Why.** On 2026-11-29 the fleet had 11 advisories, all in externa-core, and none of the 6 published ones had a CVE ID. Without one, scanners that read the CVE list (Composer audit sources, distribution trackers, the operator's own tooling) never hear of the fix, and the CRA (F38) expects disclosed vulnerabilities to be identifiable.

**Checked by.** F41 in the conventions check: `SECURITY.md` mentions the CVE. `scripts/check-repo-settings.mjs` in app-ui: every published advisory of the repo has a `cve_id`, and an advisory list it cannot read is reported as such, never as empty. Advisories published before 2026-11-29 without one (six in externa-core) are remediated by requesting the ID on each, tracked in that repo's adoption issue; GitHub accepts CVE requests on published advisories.

**Exceptions.** An advisory for a vulnerability that never reached a release (found and fixed between two releases) needs no advisory and no CVE; the CHANGELOG `Security` entry is enough.

## F42 OWASP API Security Top 10 and CWE Top 25 traceability

**Rule.** Every product keeps `docs/security-traceability.md` (from `standards/templates/security-traceability.md`) with two tables: one row per [OWASP API Security Top 10 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) risk (`API1:2023` … `API10:2023`) and one row per weakness of the [2025 CWE Top 25](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html). Each row has a **Status** (**Covered**, **Partial**, **Not applicable**, **Gap**), the **Evidence** (the test, conformance check, ASVS row (F34) or package control that proves it, or why it does not apply) and, for a Gap, the issue (a safe public issue, or the private advisory when the gap itself is sensitive, F19). The page maps; the ASVS register stays the full checklist. A CodeQL alert closed as a false positive or accepted risk names its CWE and the row it belongs to.

**Why.** On 2026-11-29 no product mapped either list, although CodeQL already reports CWE IDs in 11 repos and excubia-app had an ASVS assessment. The two lists are what customers' security questionnaires and API reviews ask about first; one page per product answers them from evidence instead of from memory, and makes a broken object-level authorization (API1, CWE-639) a tracked gap rather than a surprise.

**Checked by.** F42 (_app_): `docs/security-traceability.md` lists every API and CWE ID of the template exactly once (GitHub Markdown tables, outer pipes optional, `\|` inside a cell), with a supported status and non-empty evidence, and in every Gap row a public issue or, for a gap that would tell an attacker where to look, a private advisory reference (`GHSA-…` or "private advisory"), as F19 requires.

**Exceptions.** Memory-safety weaknesses (CWE-787, CWE-125, CWE-416, CWE-120, CWE-121, CWE-122, CWE-476) are **Not applicable** for PHP and TypeScript code with that reason; the row stays.

## F47 Third-party browser origins

**Rule.** Serve fonts, scripts, stylesheets and other browser resources from the product's own deployment. Use relative URLs for same-origin assets, bundle fonts and dependencies, and use the deployment's own Reverb host. Developer-only Vite and operator-configured first-party storage and Reverb endpoints are part of that deployment. Third-party resources, including CDNs, tracking, avatars, map tiles and frames, require a reason in the product-owned `standards/third-party-origins.json`. Review destinations that are assembled at runtime, including redirects and optional integrations, when reviewing the feature that loads them.

Commit an empty allowlist as `{ "origins": {} }`. Use canonical origins as keys (scheme, host and optional non-default port), without a path or trailing slash. Wildcards are forbidden. A Leaflet tile URL may use `{s}.` as the first hostname label in the key when the provider uses a subdomain template. The template entry covers that literal template only. Protocol-relative URLs and CSP host sources without a scheme require entries for both HTTP and HTTPS. Prefer absolute HTTPS URLs for third-party resources.

```json
{
    "origins": {
        "https://{s}.tile.openstreetmap.org": "The collection coordinate picker loads these basemap tiles."
    }
}
```

Signaculum also records an `oidcFrontchannelLogout` reason next to `origins`. Each signed-in relying party supplies a registered `frontchannel_logout_uri`. The logout page loads that URI in a hidden iframe, and that response's `frame-src` includes the applicable client origins and `'self'`. The entry documents this one runtime load path. [OpenID Connect Front-Channel Logout 1.0](https://openid.net/specs/openid-connect-frontchannel-1_0.html#OPLogout).

**Checked by.** Standards drift checks every `"app": true` repository, even before it adopts the wider `conventions` checks. It scans literal destinations at browser load sites in Blade, CSS, JS and TS/TSX, and explicit external hosts in CSP configuration and middleware. Navigation links, CSP keywords and schemes without a host do not name a browser load destination. Deployment-specific CSP and URLs still need review because the static check only sees committed source and built assets.

After `npm run build`, run `node scripts/check-browser-origins.mjs --require-build` from the product root to check the client assets in `public/build`. The standards sync installs this command and the reusable `php-quality.yml` runs it after building. Products with their own build job run the same command after that job's build step. Add the product allowlist before updating its standards pin.

## F58 OAuth 2.0 Security BCP (RFC 9700)

**Rule.** Every OAuth 2.0 authorization server and confidential or public client in the fleet follows [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) (OAuth 2.0 Security Best Current Practice), approved for the fleet on 2026-12-10:

- **PKCE:** S256 for all authorization-code clients; `plain` is refused. Authorization servers enforce the [§2.1.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.1) downgrade check (refuse a `code_verifier` when no challenge was registered for the code).
- **Mix-up defence:** clients that can use more than one authorization server protect against issuer mix-up ([§2.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1)), for example with [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html) `iss` in the authorization response and matching discovery.
- **Grants:** the implicit grant stays off (fleet choice). The resource-owner password grant stays off for OAuth clients; first-party password sign-in and F52 password policy are unchanged.
- **Redirect URIs:** exact string match (loopback port variation only where RFC 8252 allows it).
- **Refresh tokens (public clients):** rotate on use with reuse detection that revokes the family ([§2.2.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.2.2)).
- **Access tokens:** [§2.2.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.2.1) recommends sender-constrained access tokens (DPoP or mTLS). That recommendation is independent of refresh-token rotation; the fleet may adopt it later without treating rotation as a substitute.
- **Lifetimes:** short access tokens; refresh tokens and authorization codes stay within the bounds the issuer documents.
- **CSRF:** clients send `state` (and OpenID clients `nonce`) with single-use, time-bounded storage.
- **Bearer tokens:** send in the `Authorization` request header. Do not put access tokens in URI query strings ([§4.3.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.3.2)). OpenID Connect UserInfo may still accept a form-body token where [OIDC Core §5.3.1](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoRequest) allows it.

**Why.** The 2026-12-10 security audit pinned RFC 9700 as the fleet OAuth baseline. Most issuers already matched it; the rule stops a future grant, redirect or multi-issuer client change from shipping without the BCP.

**Checked by.** Package and product security checklists (F12) and their red-first tests; review of authorization and token endpoints. No fleet-wide static conventions check yet: the controls live in package and product code that a source scan cannot name safely across repos.

**Exceptions.** A protocol surface that must diverge documents the RFC section and the compensating control in its F12 checklist.

## F59 JWT BCP (RFC 8725)

**Rule.** Every JWT issuer and verifier in the fleet follows [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) (JSON Web Token Best Current Practice), approved for the fleet on 2026-12-10:

- **Algorithms:** an explicit allowlist. For signed-token profiles, reject `alg: none` regardless of key configuration ([§3.2](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.2)). Refuse `HS*` when the trusted key is asymmetric.
- **Keys:** bind verification to issuer-trusted keys. Follow the profile's key distribution for `kid` and JWKS refresh (for example fetch/refetch from a trusted JWKS when that profile distributes keys that way) ([§3.8](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.8)).
- **Claims:** validate `iss`, `aud`, `exp`, and `nbf` / `iat` when the profile requires them; refuse untrusted audiences.
- **Cross-JWT confusion:** when one issuer mints more than one JWT kind, validation rules for each kind must be mutually exclusive ([§3.12](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.12)). Distinct signing keys and explicit `typ` values are two ways to achieve that; either or both may be used. Explicit types are recommended for new JWT uses ([§3.11](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.11)). OIDC ID tokens may omit `typ` or use a generic value when the relying party applies the OIDC Core profile checks; do not require distinct keys solely because ID and logout tokens share an issuer signing key.
- **RFC 9068 access tokens:** issuers default to `typ` `at+jwt` (or the equivalent `application/at+jwt` media type spelling on the wire). Verifiers accept either spelling and still check `iss`, `aud`, `exp`, `iat`, `jti` and the signature ([RFC 9068 §§2 and 4](https://www.rfc-editor.org/rfc/rfc9068.html#section-2)).

**Why.** The 2026-12-10 audit needed a JWT baseline that matches RFC 8725 without breaking existing OIDC ID-token and shared-signing-key deployments.

**Checked by.** F12 security checklists and named tests in the OIDC and OAuth packages; review of JWT validators. No fleet-wide static conventions check yet: typing and allowlists are package-specific.

**Exceptions.** A verifier that cannot yet require `typ` on tokens already in the wild documents the mutually exclusive profile checks it does enforce in its F12 row until the next breaking token version.

## F60 MCP authorization (revision 2026-07-28)

**Rule.** Every MCP OAuth authorization server, protected resource and MCP client in the fleet follows the [MCP authorization specification revision 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization), approved for the fleet on 2026-12-10:

**Servers and resources**

- Protected Resource Metadata (RFC 9728). Fleet choice: include `resource_metadata` in `WWW-Authenticate` on both 401 and 403.
- Resource indicators (RFC 8707) on authorize and token requests; audience checked on every call; no token passthrough. Fleet choice: one audience per access token.
- PKCE S256, advertised in `code_challenge_methods_supported`.
- Authorization responses: servers **should** include RFC 9207 `iss` on success and error redirects and **must** advertise support when they send it.
- Scope challenges: 403 `insufficient_scope` with `scope` and `resource_metadata`.
- Bearer access tokens on protected resource requests use the `Authorization` request header.
- **Client ID Metadata Documents** are **on by default** in `laravel-mcp-oauth` 1.0 (decision 2026-12-10); fetches go through the outbound SSRF guard.
- Dynamic Client Registration (RFC 7591) may stay for compatibility but is deprecated in that MCP revision; document the deprecation where DCR is still exposed.

**Clients**

- Discover the authorization server through RFC 9728 Protected Resource Metadata. Support both RFC 8414 and OpenID Connect Discovery, validate the authorization-server metadata before use, and record its issuer.
- Validate `iss` on both success and error responses. Reject an absent `iss` if metadata advertises `authorization_response_iss_parameter_supported: true`. Compare any supplied `iss` exactly with the recorded issuer after form decoding. A mismatch requires rejecting the response before exchanging the code or acting on or displaying an error. Compare the strings without URL normalization.
- Send the canonical MCP resource URI as the RFC 8707 `resource` parameter on authorization and token requests. Send the bearer token in the `Authorization` header on every protected HTTP request.

**Access tokens (RFC 9068 highlights for Signaculum and `laravel-mcp-oauth` before RC):** `typ` `at+jwt` (or `application/at+jwt`), `iss`, `aud` (the resource), public `sub`, `client_id`, `scope`, plus mandatory `exp`, `iat`, `jti` and signature validation; resource servers check `typ`, `iss` and `aud`. Full profile: [RFC 9068 §§2 and 4](https://www.rfc-editor.org/rfc/rfc9068.html#section-2) and [ADR 0010](https://github.com/qiick-io/app-ui/blob/develop/docs/adr/0010-security-and-release-defaults.md).

**Why.** MCP connectors expect discovery metadata, audience-bound tokens and issuer-checked authorization responses. Leaving Client ID Metadata Documents off by default forced every product to opt in; the 2026-12-10 decision flips the default for 1.0.

**Checked by.** The `laravel-mcp-oauth` package tests and product MCP conformance; F12 rows for MCP OAuth properties. No additional conventions static check: the default lives in the package config and is verified there.

**Exceptions.** A product that still ships a local MCP OAuth stack until it adopts `laravel-mcp-oauth` keeps feature parity with this rule, including CIMD when it exposes dynamic client metadata.

## F61 OIDC RP-Initiated and Back-Channel Logout

**Rule.** Every OpenID Provider and relying party in the fleet implements [OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html) and [OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html), approved for the fleet on 2026-12-10:

- **Provider (RP-Initiated §§2–3):** publish `end_session_endpoint`, match `post_logout_redirect_uri` exactly against the registered list, and return `state` when supplied. Verify that the OP issued any `id_token_hint` and that a supplied `client_id` matches the client for which the token was issued. The OP should accept an expired hint if the RP identified by `aud` or `sid` has a current or recent session at the OP. Obtain end-user confirmation when no hint is provided or the hint does not belong to the current OP session with the RP or the signed-in user. If the hint is absent, redirect only if the OP confirms the legitimacy of the registered target by other means.
- **Provider (Back-Channel §§2.4–2.7):** logout tokens carry `iss`, `aud`, `iat`, `exp`, `jti`, `events`, `sid` and/or `sub`, no `nonce`. Fleet policy: `typ: logout+jwt`. Retry only potentially recoverable failures and allow time for recovery before retransmitting. Log failures.
- **Relying party:** sends `id_token_hint`, `client_id`, `post_logout_redirect_uri` and `state`; checks `state` on return. Validates the logout token (§2.6), rejects replays (`jti`), and keeps revocations durable (fleet policy may be stricter than the minimum).
- **Front-channel logout** ([Front-Channel Logout 1.0 §§2–4](https://openid.net/specs/openid-connect-frontchannel-1_0.html)) remains optional behind an explicit config flag; iframe origins follow F47 when used.

**Why.** Session termination across the fleet's SSO products has to mean the same thing on every relying party. The 2026-12-10 audit treated these specs as the logout baseline next to RFC 9700 and RFC 8725.

**Checked by.** Signaculum and `laravel-oidc` tests (F12); review of discovery documents and logout routes. No fleet-wide static conventions check yet.

**Exceptions.** A relying party that only clears its own session and never federates logout documents that limit in its F12 checklist.

## F62 OpenTelemetry semantic conventions

**Rule.** Telemetry is off by default. Under F29, any feature that sends telemetry off-server requires operator opt-in and disclosure in `docs/privacy.md`. When a product or package collects or emits telemetry, it uses [OpenTelemetry semantic conventions](https://opentelemetry.io/docs/specs/semconv/) for resource, HTTP, exception and log correlation attributes:

- **Resource:** `service.name` on the resource.
- **HTTP server spans:** `http.request.method`, `http.response.status_code` when a response status was sent, and `http.route` when a low-cardinality server route template is available.
- **HTTP client spans:** include `url.full` with credentials removed and sensitive query values scrubbed ([HTTP span conventions](https://opentelemetry.io/docs/specs/semconv/http/http-spans/)). Do not emit raw URLs with secrets or personal data. Omitting `url.full` entirely is a documented divergence from the stable client convention, not the fleet default.
- **Logs:** when trace context exists, record `TraceId` and `SpanId` on the log record ([Logs Data Model](https://opentelemetry.io/docs/specs/otel/logs/data-model/#trace-context-fields)). Exception logs follow the [exception semantic conventions](https://opentelemetry.io/docs/specs/semconv/exceptions/exceptions-logs/).
- **Privacy (F10):** keep secrets and personal data out of telemetry attributes, including structured log and exception attributes, as well as log bodies, exception messages and captured stack traces. This includes emails, tokens, passwords, raw Authorization headers and unredacted URLs containing sensitive values.

The first delivery shape (OpenTelemetry-shaped internal logs, an optional Excubia OTLP adapter, or both) is a product choice; this rule binds the attribute contract whenever telemetry exists, not a mandatory OTLP exporter.

**Why.** Approved with the general standards on 2026-12-10. Existing Excubia envelopes and reserved trace IDs were not mapped to a shared attribute vocabulary, so correlating a request across products meant reading each repo's private field names.

**Checked by.** Review of any new telemetry or OTLP adapter; Excubia and HTTP package docs when they emit correlation fields. No static conventions check yet: most products emit no telemetry today, and a vacant check would pass vacuously.

**Exceptions.** Protocol-specific health or ingest contracts that already freeze field names keep those names on the wire and map them at the telemetry boundary.
