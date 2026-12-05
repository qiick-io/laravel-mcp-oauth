# Laravel MCP OAuth repository rules

Read before changing OAuth flows, client registration, consent, data or schema contracts, security tests or mutation checks.

- Follow the binding package design and the 2026-11-22 design answers referenced in the [README](../../README.md). Read the [public API](../public-api.md), [reference schema](../reference-schema.md) and [security checklist](../security-checklist.md) for affected contracts.
- Use [CONTRIBUTING.md](../../CONTRIBUTING.md) for package-specific code and test rules. The checklist maps the design's security scenarios to their tests. Write the failing security test first and preserve fixtures that represent real formats.
- Run the [package test and mutation commands](../../README.md#testing). The per-source Pest gate includes erasure code and shipped test fakes, requires 95% for each source path with executable mutants, and runs once per class with pcov. The declaration mutation gate runs in an isolated copy and requires the contract tests to detect every annotated mutation. The [declaration mutation decision](../decisions/2026-11-28-declaration-mutation-gate.md) describes the directives and checks.
