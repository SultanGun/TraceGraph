## Summary

<!-- Briefly describe what this PR changes and why. -->

## Motivation

<!-- Link related issue(s), e.g., Fixes #123, or explain the problem being solved. -->

## Implementation Details

<!-- Summarize key code, CLI, schema, or documentation updates. -->

## Tests Performed

<!-- Confirm offline tests added/updated and local verification results. Never probe external infrastructure in tests. -->

- [ ] Added or updated deterministic unit/integration tests
- [ ] `ruff check .` passed
- [ ] `pytest` passed
- [ ] `git diff --check` clean

## Security & Privacy Implications

<!-- Describe any impact on scope validation, SSRF/redirect guards, response limits, PII redaction, or logging. -->

## Evidence & Investigation-Isolation Impact

<!-- Confirm how evidence provenance, snapshot canonicalization/digests, and cross-investigation isolation are preserved. -->

## Documentation Impact

<!-- List any updates to README.md, CHANGELOG.md, docs/, or CLI help text (or note if not applicable). -->

## Checklist

- [ ] Changes stay strictly within the PR scope (no unrelated refactors)
- [ ] No secrets, credentials, or private investigation data included in code, fixtures, or logs
- [ ] Unsupported relationships are never presented as verified
- [ ] Database schema changes (if any) include a forward-only migration and migration tests
