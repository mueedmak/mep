# Code quality and maintenance

This cleanup follows the final-evaluation criteria: readable implementation,
meaningful documentation, traceable requirements and reproducible tests.
It does not certify production readiness or validate the custom scoring weights.

## Safe starting point

Before changing source, the complete non-ignored working tree was copied and
hash-checked: 301 files, including uncommitted work. The private backup is
https://github.com/mueedmak/CAVE-OT-backup-2026-12-04, commit
`0390867101a0696d2210f2d386eed8cfd6e45e8e`. Its `main` branch is the preserved
baseline. Cleaned work belongs on `codex/code-quality` in that repository.
Never push cleanup commits to the original `AmnaAsifSaleem/FYP` repository.

Credentials, keys, databases, large models and ignored datasets remain local.
The source backup is not a replacement for encrypted database/model backups.

## Conventions

- Python 3.11; four-space indentation; double-quoted strings; 100-column target.
- Functions and local variables describe their domain purpose. Short mathematical
  symbols remain acceptable inside published equations; established public API
  names are preserved unless callers are migrated together.
- Module docstrings explain responsibility. Core function docstrings explain
  contracts, evidence assumptions, failure behavior and side effects.
- Comments explain why: unknown evidence, transaction ownership, approval gates,
  timestamp freshness, supported vector formats and safe cleanup boundaries.
  Do not narrate obvious assignments or claim standards mandate project choices.
- Catch expected errors near parsing/network boundaries. Worker/process boundaries
  may catch `Exception` to report failure, but must not swallow `KeyboardInterrupt`
  or `SystemExit`. Historical VM scripts are not the supported runtime.
- SQL values use parameters. Dynamic identifiers use `psycopg2.sql.Identifier`;
  dynamically assembled table names must come from a fixed internal allowlist.
- Evidence writes remain transactional. A scan cannot silently promote unverified
  identity, and advice cannot bypass stale-evidence or safety checks.
- Never log passwords, TOTP seeds, session keys or provider tokens.

These conventions draw on [PEP 8](https://peps.python.org/pep-0008/) for readable
Python and [PEP 257](https://peps.python.org/pep-0257/) for docstring semantics.
The repository's 100-column target is an explicit team convention, not PEP 8's
default line limit. See [pytest fixture guidance](https://docs.pytest.org/en/stable/how-to/fixtures.html)
for shared setup/teardown and [Ruff's formatter documentation](https://docs.astral.sh/ruff/formatter/)
for the distinction between checking and rewriting source. The CI database setup
uses GitHub's documented [PostgreSQL service-container pattern](https://docs.github.com/en/actions/tutorials/use-containerized-services/create-postgresql-service-containers).

## Reproducible checks

```powershell
python -m pip install -r requirements-dev.txt
npm ci --ignore-scripts
python -m ruff check .
python -m ruff format --check .
npm run format:check
$env:CAVE_OT_TEST_DB='1'
python -m pytest tests -q -p no:cacheprovider
```

`pyproject.toml` defines the lint policy. It checks syntax/import errors,
undefined names, unused bindings, ambiguous names, bare exception handlers,
mutable defaults, escape sequences and import sorting. `E402` is explicitly
excluded because standalone Windows/VM entry points bootstrap sibling-module
paths before importing them. Converting those scripts into an installed package
is remaining architectural work; the exclusion is not a hidden clean bill.

Prettier formats owned standalone JavaScript and stylesheets.
Vendor distributions keep their licenses and upstream formatting. Jinja templates
use pinned djLint for template-aware formatting. Page scripts are separated into
`Dashboard/static/pages/`, and layout CSS is in `Dashboard/static/base.css`.
Server expressions and JavaScript string literals stay with appropriate parsers.
Formatting output is not evidence of functional
correctness; the regression and browser checks supply that evidence separately.

## Structural changes

The policy engine now separates scope checks and five named evidence evaluators
from decision aggregation. Applicability now separates CPE decoding, version-bound
checks, preserved-source assessment and the conservative legacy fallback.
The shared PostgreSQL fixture lives in `tests/conftest.py`, with cleanup on setup
failure, instead of relying on an apparently unused fixture import between tests.

Removed unreachable duplicate database-writing code and unused bindings. Fixed
missing evaluation-script imports, repository-relative model paths and mutable
metric defaults. These are code fixes; historical evaluation results were not
rerun or relabeled as current model accuracy.

## Walkthrough order for evaluators

1. `common/pipeline_paths.py`: configuration and literal environment handling.
2. `snapshot_io.py`: atomic complete-cycle publication and checksum validation.
3. `monitoring/smart_discover.py` / `vulnerability_matching/cve_discovery.py`: observations and candidate retrieval.
4. `cve_applicability.py`: source evidence and conservative applicability.
5. `risk_scoring/cvss31.py` / `risk_scoring/contextual_risk.py`: standard severity versus custom priority.
6. `Database/evidence_store.py`: attestations, stale tokens and reassessment.
7. `Policy_Compliance/policy_engine.py`: deterministic rules and unknown evidence.
8. `Dashboard/remediation_api.py`: confirmed eligibility, caching and decisions.
9. `Remediation/retrieval.py` / `remediation_advisor.py`: sourced context and model output.
10. `Dashboard/security.py` / `Database/backup_service.py`: access and recovery.

Use `SOURCE_INDEX.md`, `SRS_TRACEABILITY.md`, `TEST_PLAN.md` and the final cleanup
results report alongside this walkthrough. Remaining high-complexity database and
monitoring routines need continued review; zero selected lint findings does not
mean every function is optimal or every SRS requirement is fulfilled.
