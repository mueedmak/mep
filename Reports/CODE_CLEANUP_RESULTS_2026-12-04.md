# Code cleanup and verification — 4 December 2026

## Backup and publication boundary

The current work was backed up before source changes in the private repository
https://github.com/mueedmak/CAVE-OT-backup-2026-12-04. The preserved `main` commit
is `0390867101a0696d2210f2d386eed8cfd6e45e8e` (301 working-tree files copied and
hash-checked). The cleaned source is published only on `codex/code-quality` in
that new repository. No commit or push is made to `AmnaAsifSaleem/FYP`.

The independent local baseline is `.local/pre-cleanup-source-2026-12-04`, exported
from the preserved commit. Do not use the cleaned branch working directory as
the baseline for future equivalence checks. Ignored credentials, enrollment keys,
database files, model binaries and large datasets remain local.

## Delivered cleanup

- Consistent Python layout, imports and explicit exception boundaries across the
  maintained source, including historical scripts retained for reference.
- All **156 maintained Python modules** have a module-purpose docstring; added
  or restored 54 module docstrings and documented 76 core functions/classes.
- Removed unreachable duplicate database-write code, unused bindings and redundant
  imports. Fixed missing evaluation-script imports, repository-relative model paths,
  mutable metric defaults and invalid Windows-path escape sequences.
- Split the policy engine into rule-scope checks, named evidence evaluators and
  aggregation. Its public `evaluate` cyclomatic complexity decreased **82 → 35**.
- Split applicability into CPE decoding, firmware constraints, preserved-source
  assessment and legacy explanation. Its public `evaluate` decreased **53 → 4**;
  the most complex remaining helper in that module is 27. These are static
  maintainability measurements, not runtime accuracy measurements.
- Centralized the disposable PostgreSQL fixture in `tests/conftest.py`, including
  cleanup when setup fails. It no longer relies on an apparently unused fixture
  import between test modules.
- Separated ten page scripts into `Dashboard/static/pages/` and layout styles
  into `Dashboard/static/base.css`. Templates now contain markup rather than
  large compressed script/style blocks. Updated UI test loading accordingly.
- Added pinned Ruff, djLint and Prettier configuration, a locked frontend developer
  dependency, `tools/check_quality.py` and a GitHub Actions workflow.
- Excluded local credentials, keys, development tools and backups from the Docker
  build context. Vendor assets retain upstream formatting/license notices.
- Added a 211-file source index, SRS traceability, a test plan and an evaluation
  presentation/code walkthrough under `docs/`.
- Removed the replay test's dependency on ignored local model binaries. It now
  generates a tiny explicitly synthetic corpus in its temporary directory and
  requires at least one candidate to reach the isolated database. Private model
  artifacts are neither published nor needed for CI.

## Final local results

| Verification | Result | Saved evidence |
| --- | --- | --- |
| Baseline regression before cleanup | 239 passed | `Testing/reports/cleanup-baseline-2026-12-04.xml` |
| Final regression with PostgreSQL tests enabled | **239 passed; zero failures, errors or skips** | `Testing/reports/cleanup-final-2026-12-04.xml` |
| Selected Python lint policy | Pass, zero findings | `pyproject.toml`; one-command quality gate |
| Python/template/frontend formatting | All configured checks pass | `tools/check_quality.py`, pinned configuration and lockfile |
| Policy/applicability preservation | 1,000 seeded cases each, **zero mismatches** | `Testing/reports/refactor-equivalence-2026-12-04.json` |
| Browser integration | Evidence, remediation and graph pages; asset escaping; zero uncaught exceptions | `Testing/reports/cleanup-browser-2026-12-04.json` |
| Real AI integration | Fictional fixture in disposable schema; 69-word summary; ALLOW; audited review HTTP 200; original records unchanged | `Testing/reports/cleanup-ai-2026-12-04.json` |
| Encrypted recovery | Restored 15 assets, 187 associations and 15 policy assessments in disposable database; original unchanged | `Testing/reports/cleanup-backup-2026-12-04.json` |
| Rebuilt monitoring integration | Two fresh cycles, 15 discovered assets, 187 candidates, five APIs HTTP 200; 14 active at capture | `Testing/reports/cleanup-live-2026-12-04.json` |
| Source structure / static complexity | Module inventory and before/after evaluator measurements | `Testing/reports/code-quality-after-2026-12-04.json` |

Intermediate failures were investigated rather than concealed: fixture registration
was centralized after lint removed an implicit fixture import. The JSON round-trip
property retained all correctness assertions but removed an unrelated 200 ms disk-I/O
deadline; performance remains a separate benchmark. The failed timing attempt is
retained as `cleanup-timing-attempt-2026-12-04.xml`.

An initial CI run exposed the replay's hidden local-model dependency; the synthetic
fixture correction keeps the integration case enabled rather than skipping it.
The CI workflow provides an independent Linux reproduction with a disposable
PostgreSQL service. Its actual run status must be read from GitHub Actions; adding
a workflow is not itself a passed CI run. Windows-only WSL checks may legitimately
skip on Linux and must remain visible as skips.

## Important limits and unchanged behavior

This is a repository-wide cleanup, not a claim that every routine is optimal.
Database reassessment, orchestration and some historical ML explanations still
have high complexity. The lint policy intentionally permits path-bootstrap imports
(`E402`); an installed-package migration is future architectural work.

No scoring coefficients were changed. The custom risk formula still has the
unsupported-weight issue recorded in `FORMULA_SOURCE_AUDIT_2026-12-04.md`.
No independent model-accuracy, OT-safety, usability, uptime or 100-user performance
claim follows from these checks. SRS gaps remain explicit in `docs/SRS_TRACEABILITY.md`.

The dashboard still runs locally at http://127.0.0.1:5000, with authentication
disabled as requested. Role/MFA/CSRF logic remains available and is verified in
isolated security tests; the live demo must not be described as enforcing it.
