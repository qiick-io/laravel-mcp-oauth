# Security policy

## Supported versions

| Version                   | Security fixes                                       | Supported until          |
| ------------------------- | ---------------------------------------------------- | ------------------------ |
| `1.x` (first stable line) | From `1.0.0`, as a patch release                     | set at the 1.0.0 release |
| Latest pre-release        | Fixed in the next pre-release (not a supported line) | none                     |
| Older versions, `develop` | No: upgrade to the latest stable release             | ended                    |

No stable line exists yet. The maintainer sets the `1.x` end date as a calendar date when `1.0.0` ships. The end date of a major line is set when it ships and never shortened (Cyber Resilience Act Art. 13(8)).

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting: **Report a vulnerability** on this repository's **Security** tab. We acknowledge a report within 72 hours and agree a disclosure date with you.

## Security updates

A fix ships free of charge as a separate security release: a patch on every supported line, never bundled with new features, with a `Security` entry in the CHANGELOG. Every fix is published in a GitHub security advisory with a CVE ID, requested from GitHub before the advisory is published, so the GitHub Advisory Database, Dependabot and `composer audit` tell operators. Watch this repository's releases and security advisories to hear of a fix the day it ships. A finding that spans several qiick repositories (for example `qiick/laravel-api-keys` or `qiick/laravel-access`) is coordinated in each one's advisory; the CVE counting rules decide the IDs (one per vulnerability, so a flaw in a shared package keeps one CVE that lists every affected package).

Every release attaches a CycloneDX SBOM and a source archive with build provenance, verifiable with `gh attestation verify`.

## What we treat as critical

This package is the OAuth authorization server for every qiick `/mcp` endpoint. Reports about dynamic client registration or redirect URI bypass, host-header discovery poisoning, refresh-token family races, consent widening, missing-key 500s, dual-door selection mistakes, or token material in logs, events or audit records are treated as critical.

Every security pull request needs an independent adversarial review before merge, with mutation scores read from the CI log.

## Release integrity

Release tags are signed by the maintainer and show as **Verified** on GitHub; a release whose tag is not Verified is not ours. Releases are cut from `main`, and Packagist publishes only on the maintainer's explicit instruction. Never trust an untagged `develop` commit as a production dependency.
