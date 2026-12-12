# Test plan for the cleaned CAVE-OT prototype

## Purpose and environment

Demonstrate that the cleanup preserves delivered behavior and that core workflows
remain integrated. Use Python 3.11, Node.js, configured PostgreSQL and the isolated
Docker testbed. Record tool versions, source hashes, enabled test scope and report
paths. Never turn simulated cases into production vulnerability confirmations.

## Test levels and cases

| Case | Scenario and expected outcome | Automated evidence |
| --- | --- | --- |
| T01 | Reject malformed CVEs/assets, non-finite scores and invalid bounds | `tests/test_evidence_flow.py`, `tests/test_risk_formula.py` |
| T02 | Follow supported CVSS equations; retain unknown vector/CIA evidence | `tests/test_risk_standards.py` |
| T03 | Exact/alias/family products and inclusive/exclusive firmware constraints | `tests/test_cve_matching.py` |
| T04 | Preserve attestations across scans; invalidate changed identity/source | `tests/test_evidence_database.py` |
| T05 | Require current sourced evidence for analyst applicability decisions | `tests/test_evidence_database.py` |
| T06 | Treat missing policy evidence as UNKNOWN; ML cannot override hard rules | `tests/test_evidence_flow.py`, `tests/test_policy_database_flow.py` |
| T07 | Enforce pending-only, blocked-advice and stale-approval decisions | `tests/test_policy_database_flow.py`, `tests/test_evidence_flow.py` |
| T08 | Escape displayed evidence and send structured decision notes | `tests/test_remediation_ui.py`, `tests/ui/test_remediation_workflow.js` |
| T09 | Apply alert windows, duplicate handling and signature severity correctly | `tests/test_ids_evidence.py`, `tests/test_risk_standards.py` |
| T10 | Reject incomplete/corrupt snapshots before database ingestion | `tests/test_evidence_flow.py`, `tests/test_policy_database_flow.py` |
| T11 | Keep graph depth/cost contracts and host-side enrichment consistent | `tests/test_attack_path*.py`, `tests/test_sync_db_attack_paths.py` |
| T12 | Deny unauthorized writes; enforce role, CSRF, MFA replay and lockout | `tests/test_security.py` with temporary account storage |
| T13 | Report failed scan startup, concurrent operations and retry states | `tests/test_scan_controls.py` |
| T14 | Preserve policy/applicability outputs across refactoring | `Testing/verify_refactor_equivalence.py`: 1,000 seeded cases per evaluator |
| T15 | Restore an encrypted backup in a disposable database | `Database/backup_service.py --verify-restore` |
| T16 | Complete a real AI request, safety gate and audited decision | `Testing/verify_ai_remediation.py`: fictional fixture, disposable schema |
| T17 | Publish two new monitoring cycles and ingest them into dashboard APIs | `Testing/verify_live_monitoring.py` |
| T18 | Render dashboard/evidence/remediation/paths and preserve readable layouts | `Testing/review_ui.js` plus saved browser verification reports |

These are test groups; individual parameterized cases and exact outcomes are
recorded in JUnit XML. A scripted check passing is not proof of real-world accuracy.

## Execution

```powershell
$env:CAVE_OT_TEST_DB='1'
python -m pytest tests -q -p no:cacheprovider --junitxml=Testing/reports/cleanup-final-2026-12-04.xml
python Testing/verify_refactor_equivalence.py --baseline-root .local/pre-cleanup-source-2026-12-04 --report Testing/reports/refactor-equivalence-2026-12-04.json
python Testing/verify_live_monitoring.py --timeout 300 --report Testing/reports/cleanup-live-2026-12-04.json
python Testing/verify_ai_remediation.py --report Testing/reports/cleanup-ai-2026-12-04.json
python Database/backup_service.py --verify-restore
```

The equivalent baseline source can also be obtained from the private backup's
preserved `main` commit. Real provider tests make billable calls. Network/engine
availability is required for integrated checks, and credentials are never stored
in published results. UI authentication is currently disabled locally at the
user's request; role/MFA tests explicitly enable isolated security configurations.

## Isolation and acceptance

- Database cases create uniquely named schemas and remove only those schemas.
  Production records and saved analyst reviews are preserved.
- The complete replay creates temporary synthetic OT/general model artifacts.
  It does not depend on the laptop's ignored binaries, and requires a candidate
  to reach database ingestion rather than accepting an empty pipeline.
- Security cases use temporary account stores; HTTP domain tests may bypass
  authentication independently of the security test group.
- Full regression must pass with database scope enabled; skipped cases must be
  identified rather than counted as passes.
- Lint/format checks must pass, and Python files must parse. Vendor files are
  excluded from owned-source formatting rather than rewritten.
- Seeded equivalence checks must report no output differences for the two
  refactored evaluators. Unexpected differences require investigation, not
  updating expected outputs just to make the suite green.
- Failed intermediate runs remain identifiable as intermediate reports. The final
  report summarizes the corrected state and links to the machine-readable results.

## Evidence still needed beyond this plan

Independent applicability labels, ranking quality, vendor-supported remediation
review, anomaly false-positive rates, representative 100-user load, usability,
sustained uptime and deployment security remain separate evaluations. Synthetic
component speed and successful integration do not establish those outcomes.

## Test results — after code reorganisation (2026-12-10)

The code was moved into feature folders (`common/`, `monitoring/`,
`vulnerability_matching/`, `risk_scoring/`, `attack_paths/`), documented, and
cryptic local variable names were renamed. Every rename was checked by comparing
the program's syntax tree before and after, so only names changed, not logic.

| Run | Command | Result |
|---|---|---|
| Full regression with database scope | `CAVE_OT_TEST_DB=1 python -m pytest tests -q` | **265 passed, 0 failed, 0 skipped** (42 s) — `Testing/reports/reorganisation-2026-12-10.xml` |
| Regression without database | `python -m pytest tests -q` | 251 passed, 14 skipped (database cases need `CAVE_OT_TEST_DB=1`) |
| Live engine from new folders | Docker engine rebuilt; one full cycle observed | discovery → anomaly → CVE scan → attack paths completed; snapshot ingested into PostgreSQL (13 attack paths stored) |
| Dashboard pages | Each page opened in a browser after restart | Pages load with data, no console errors |

### Test cases by area (count of automated cases)

| Area | Test file(s) | Cases | Result |
|---|---|---|---|
| Risk formula terms, tiers, edge cases | `test_risk_formula.py` | 73 | Pass |
| CVSS 3.1 standard equations, IDS weighting | `test_risk_standards.py` | 28 | Pass |
| CVE product/firmware applicability | `test_cve_matching.py` | 40 | Pass |
| Evidence validation and snapshot integrity | `test_evidence_flow.py`, `test_evidence_database.py` | 32 | Pass |
| Attack paths (unit, properties, integration, sync) | `test_attack_path*.py`, `test_sync_db_attack_paths.py`, `test_unassessed_path_cost.py` | 27 | Pass |
| Policy rules and analyst review | `test_policy_database_flow.py`, `test_policy_manual_review.py` | 16 | Pass |
| Remediation advisor (UI, evidence fingerprint) | `test_remediation_ui.py`, `test_remediation_fingerprint.py` | 4 | Pass |
| NVD source refresh (manual + scheduled) | `test_source_refresh.py`, `test_scheduled_cve_refresh.py` | 6 | Pass |
| IDS alerts and rule details | `test_ids_evidence.py`, `test_ids_rules.py` | 9 | Pass |
| Scan start/stop, Docker backend, monitoring view | `test_scan_controls.py`, `test_docker_backend.py`, `test_monitoring_view.py`, `test_availability_demo.py` | 20 | Pass |
| Security (roles, CSRF, MFA, lockout) | `test_security.py` | 4 | Pass |
| Dashboard UI scripts (Node.js) | `test_alert_graph_ui.py`, `test_vulnerability_cards.py`, `test_new_workflows.py` | 6 | Pass |

Note: `test_policy_database_flow.py` now replaces the automatic NVD refresh with a
stub, so the test stays offline and does not depend on the live NVD record of the
fictional CVE it uses.

### Manual UI test — every dashboard control (2026-12-10)

Each control was clicked in a browser against the live system. Buttons that
record an analyst decision were opened and cancelled (or sent with an empty
form) so no artificial decisions entered the real records; their save paths are
covered by the automated database tests above.

| Page | Controls tested | Result |
|---|---|---|
| All pages | Sidebar links; Passive Scan toggle (stop, then start: containers removed and rebuilt, new cycle synced) | Pass |
| Home | KEV links, VIEW ALL | Pass |
| Assets | ALL / ACTIVE / NON-ACTIVE / NOT MONITORED / OT ZONE / IT ZONE filters (OT 10 + IT 5 = 15), search, device card opens CVE list, ✕ closes | Pass |
| Vulnerabilities | Tier filters (3 + 19 + 79 + 9 = 110), date range, search, sort by CVE ID / CVSS / EPSS / Risk / Discovered both directions | Pass |
| Alerts | Sort menu + direction for detected / severity / zone / protocol, sortable headers, REFRESH, signature popup (policy and Suricata) and ✕ | Pass |
| Policy | Decision filters, search, REFRESH, EVALUATE ALL, Evaluate, View evidence, RE-EVALUATE ASSET, Manual decision form (empty save blocked), Cancel | Pass |
| Attack Paths | Zoom in / out / reset, node hover tooltip and Node Detail panel | Pass |
| Evidence review | Device selector, JUDGE dialog (empty save blocked, ✕ closes), SAVE EVIDENCE and SAVE PASSAGE (empty save blocked), advisory CVE selector | Pass |
| Remediation | SHOW HISTORY (7 → 24), SHOW BLOCKED, REFRESH, GENERATE FOR ALL (no eligible candidates), APPROVE / REJECT / DEFER routes (checked against a non-existent record → 404) | Pass |

After the final dashboard restart all eight pages loaded with no browser console errors.
