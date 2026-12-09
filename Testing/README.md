# CAVE-OT verification

Run commands from the repository root with Python 3.11 and Node.js installed.
Install `requirements-dev.txt`; configure PostgreSQL and `.env` as described in
`Reports/DEMO_GUIDE.md`. The current automated suite lives in `tests/`.

## Regression

```powershell
$env:CAVE_OT_TEST_DB='1'
python -m pytest tests -q -p no:cacheprovider --junitxml=Testing/reports/regression-current.xml
```

Without `CAVE_OT_TEST_DB=1`, live PostgreSQL tests skip. Opt-in database tests
create and remove disposable schemas; they do not modify production tables.
Security tests use temporary account stores. LLM unit tests mock the provider.

On 3 December 2026 the full suite passed **239 tests**, with no skips or failures.
See `reports/regression-2026-12-03.xml`. A passing suite establishes the tested
contracts, not real vulnerability accuracy, prediction quality or OT safety.

## Integrated checks

With the dashboard and Docker testbed running:

```powershell
python Testing/verify_live_monitoring.py --timeout 300 --report Testing/reports/live-monitoring-current.json
python Testing/verify_ai_remediation.py --report Testing/reports/ai-remediation-current.json
python Testing/benchmark_runtime.py --report Testing/reports/component-benchmark-current.json
python Database/backup_service.py --verify-restore
```

The monitoring check waits for two new complete snapshots, validates Suricata,
checks database ingestion and authenticates to five dashboard APIs. Allow time
for real pipeline work; a cycle is not guaranteed every ten seconds.

The AI check makes one billable provider call using a fictional asset and CVE in
a disposable schema. It exercises evidence, generation, gatekeeping and analyst
decision auditing. It does not confirm a production finding or prove AI quality.

The component benchmark uses synthetic data. It measures scoring and graph
execution time separately from discovery, ingestion, browser updates and accuracy.
Backup verification decrypts into a temporary directory under `.local`, restores
only to a randomly named disposable database, then removes that database.

## Browser review

`Testing/review_ui.js` connects to an isolated Chromium debugging endpoint on
localhost port 9333 (override with `CAVE_OT_UI_DEBUG_PORT`). Launch a separate
headless browser with its profile under `.local`; do not reuse a personal profile.

```powershell
node Testing/review_ui.js Testing/reports/browser-review-current.json
```

Local validation credentials are read from `.local/admin-bootstrap.txt` or the
`CAVE_OT_TEST_*` environment variables. They are never written into test reports.
TOTP codes cannot be reused: separate sign-ins should use distinct time steps.
The review checks evidence, remediation and graph rendering, asset text escaping,
and uncaught JavaScript errors. Screenshots remain private under `.local/ui-review`.

Historical files under `unit_tests/`, `test_data/` and older reports describe
previous iterations. Use `Reports/IMPLEMENTATION_STATUS.md` for delivered behavior
and outstanding independent evaluation requirements.
