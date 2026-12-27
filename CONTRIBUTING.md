# Contributing to TraceGraph

Thank you for your interest in contributing to **TraceGraph**! TraceGraph is a local-first, evidence-first OSINT infrastructure intelligence platform, and every contribution is reviewed against strict correctness, determinism, and defensive security invariants.

---

## 1. Environment & Development Setup

### Supported Python Versions
- **Python 3.12+** (tested on Python 3.12, 3.13, and 3.14)
- **SQLite 3.35+** (bundled with standard Python)

### Clone & Virtual Environment

```bash
git clone https://github.com/SultanGun/TraceGraph.git
cd TraceGraph
```

Create and activate an isolated virtual environment:

- **Linux / macOS:**
  ```bash
  python3 -m venv .venv
  source .venv/bin/activate
  ```
- **Windows PowerShell:**
  ```powershell
  python -m venv .venv
  .\.venv\Scripts\Activate.ps1
  ```

### Install Editable Package + Dev Dependencies

```bash
pip install -e ".[dev]"
tracegraph version
```

---

## 2. Running Tests & Linters

All changes must pass both the static linter and the full test suite before opening a pull request:

```bash
# Static lint checks (line length 100, rules E, F, I, W, UP)
ruff check .

# Full unit and integration test suite
pytest

# Optional: statement coverage report
pytest --cov=tracegraph

# Optional: verify clean whitespace and conflict markers
git diff --check
```

---

## 3. Core Engineering Invariants

Contributors must preserve these non-negotiable architectural guarantees (see [docs/architecture.md](docs/architecture.md) and [docs/data-model.md](docs/data-model.md)):

1. **Evidence-First Provenance:** Never present an entity relationship as `[VERIFIED]` unless it is linked via `relationship_evidence` to at least one supporting observation in the target investigation.
2. **Temporal Truth:** Keep `observed_at` (when telemetry was observed) distinct from `ingested_at` (when stored locally), both timezone-aware in UTC. Never infer decommissioning solely from missing observations (`UNOBSERVED` != deleted).
3. **Investigation Isolation:** Entities and relationships are normalized globally, but observations, snapshots, diffs, and reports must never leak observation IDs or findings across different investigations.
4. **Snapshot Immutability & Determinism:** Captured snapshots must remain immutable and produce identical canonical JSON and SHA-256 digests regardless of dictionary or collection ordering.
5. **Offline Tests Only:** Tests must **never** probe external targets, live DNS servers, or public RDAP endpoints. Use dependency injection, `MockDNSCollector`, `httpx.MockTransport`, or local fixtures.
6. **Defensive & Security Boundaries:**
   - Validate target scope (`ScopeValidator`) before initiating any network I/O.
   - Maintain SSRF defenses (`is_public_ip`, RFC private/reserved blocking, HTTPS-only RIR redirect checks, 512 KB streaming caps, and conservative rate limits).
   - Strip personal contact details (vCard PII) before persisting registry responses.
   - Never expose secrets, tokens, or sensitive local environment details in logs or reports.
   - Keep security limitations documented honestly (see [docs/threat-model.md](docs/threat-model.md)).

---

## 4. Branch, Commit, and Pull Request Workflow

1. **Fork & Branch:** Branch from an up-to-date `master` using descriptive names:
   - `feat/<short-name>` for new capabilities
   - `fix/<short-name>` for bug fixes
   - `docs/<short-name>` for documentation updates
   - `security/<short-name>` for security hardening
2. **Commit Style:** Follow Conventional Commits (e.g., `feat(cli): ...`, `fix(storage): ...`, `docs: ...`, `test: ...`, `ci: ...`).
3. **Keep Changes Focused:** Avoid unrelated refactoring, unrequested dependency additions, or undocumented schema changes. Any database schema change requires an explicit forward-only versioned migration in `src/tracegraph/storage/migrations.py` with tests covering upgrade paths and idempotency.
4. **Pull Request Expectations:**
   - Complete all sections of the [Pull Request Template](.github/pull_request_template.md).
   - Include unit and/or integration tests demonstrating both the positive path and failure/edge cases.
   - Ensure GitHub Actions CI (`ruff check .` and `pytest`) passes on your PR.

---

## 5. Reporting Bugs, Requesting Features, & Security Issues

- **Bugs:** Open an issue using the [Bug Report template](.github/ISSUE_TEMPLATE/bug_report.yml). Provide sanitized logs only—never paste private investigation data or credentials.
- **Features:** Open an issue using the [Feature Request template](.github/ISSUE_TEMPLATE/feature_request.yml). Explain the defensive use case and expected outcome.
- **Security Vulnerabilities:** Follow [SECURITY.md](SECURITY.md). Do **not** post exploitable vulnerability details in public issues.

---

## 6. Code of Conduct

All contributors and maintainers are expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
