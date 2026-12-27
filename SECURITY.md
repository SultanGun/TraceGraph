# Security Policy

TraceGraph is a defensive OSINT infrastructure intelligence platform currently in alpha development. Security boundaries, SSRF protections, and evidence integrity are treated as core engineering invariants.

## Supported Versions

During the alpha development phase, security fixes are applied only to the latest `0.3.x-alpha` release line on `master`. Earlier alpha releases do not receive backported security patches.

| Version | Supported |
| :--- | :--- |
| `0.3.2-alpha` (latest `0.3.x-alpha`) | Yes |
| `< 0.3.2-alpha` | No |

## Private Reporting Channel Status

**Important for reporters and repository administrators:**

Inspection of the GitHub repository settings for `SultanGun/TraceGraph` indicates that **GitHub Private Vulnerability Reporting is not currently enabled** (`enabled: false`), and no dedicated security email address has been configured yet.

Repository administrators must enable **Private Vulnerability Reporting** under **Settings → Security → Code security → Private vulnerability reporting** (or publish a verified security contact address in this file) before private advisories can be submitted directly on GitHub.

## How to Report a Vulnerability

1. **Do NOT publish exploitable details in public GitHub issues, pull requests, or comments.** Do not post active exploit payloads, sensitive investigation data, credentials, or personal contact information.
2. If **GitHub Private Vulnerability Reporting** has been enabled on `SultanGun/TraceGraph`, submit a report directly via the repository's **Security → Advisories → Report a vulnerability** workflow.
3. If Private Vulnerability Reporting is not yet enabled, open a brief, non-exploitable GitHub issue requesting a private communication channel from the maintainers. Include **only** the affected component area (for example, `RDAP redirect validation` or `snapshot canonicalization`) and do **not** include reproduction payloads or vulnerability details until a private channel is established.

## What to Include in a Private Report

Once a private channel is available, please provide:

- Affected TraceGraph version or commit SHA (`tracegraph version` / `git rev-parse HEAD`).
- Affected module, CLI command, or security invariant (see [docs/threat-model.md](docs/threat-model.md)).
- Minimal, offline reproduction steps using synthetic targets, local mock HTTP servers, or `localhost` test fixtures (never target third-party infrastructure).
- Security impact assessment (for example, SSRF bypass, scope escape, cross-investigation data leak, PII exposure, or integrity bypass).
- Suggested remediation or patch details, if available.

## Triage and Disclosure Expectations

- Maintainers will review incoming reports, verify scope and reproducibility, validate affected invariants, and coordinate remediation and release notes before public disclosure.
- Because TraceGraph is currently an early alpha project maintained on a volunteer basis, **no fixed response or patch SLA is guaranteed** at this stage.

## Out-of-Scope / Known Residual Risks

Please review [docs/threat-model.md](docs/threat-model.md) before reporting architectural trade-offs that are already documented, including:

- **DNS Rebinding in HTTPX:** Standard user-space HTTP clients (`httpx`) rely on OS DNS resolution at socket connect time; DNS rebinding between URL validation and connection cannot be completely eliminated without socket-level IP pinning.
- **Unrestricted Scope (`*`):** Investigations explicitly configured with `--scope "*"` permit public targets by operator choice (private/reserved SSRF guards still apply).
- **Local Database Physical Access:** SQLite storage is local-first without application-layer encryption at rest; operators remain responsible for disk/filesystem encryption.
