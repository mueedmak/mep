# CAVE-OT — Where each feature's code lives

This is the map to use when someone asks you to "open the code for X".
Each feature has its own folder. Each dashboard page has one HTML template
and one JavaScript file with the same name.

## How data flows (one monitoring cycle)

```
simulated plant traffic ─► monitoring/               find devices, read IDS alerts, spot anomalies
                        ─► vulnerability_matching/   match devices to CVEs
                        ─► risk_scoring/             CVSS + contextual risk score per finding
                        ─► attack_paths/             cheapest IT→OT attack routes
                        ─► docker/shared/            one complete snapshot per cycle
Database/file_watcher.py ─► Database/sync_db.py ─► PostgreSQL
Dashboard/app.py         ─► pages: Assets, Vulnerabilities, Alerts, Policy,
                            Attack Paths, Evidence review, Remediation
```

## Feature → folder → files → dashboard page

| Feature | Folder | Main files | Dashboard page |
|---|---|---|---|
| **Passive monitoring & asset discovery** | `monitoring/` | `cave_monitor.py` (engine loop + terminal view), `smart_discover.py` (finds devices in captured traffic), `ids_context.py` (Suricata alert time window), `anomaly_detector.py` (per-device traffic baseline), `docker_backend.py` (start/stop the Docker testbed) | Home (scan control), Assets |
| **Vulnerability matching (CVE ↔ device)** | `vulnerability_matching/` | `cve_discovery.py` (TF-IDF candidate search), `cve_applicability.py` (vendor/product/firmware rules → CONFIRMED / POTENTIAL / NOT_AFFECTED) | Vulnerabilities |
| **Risk scoring** | `risk_scoring/` | `cvss31.py` (standard CVSS 3.1 equations), `contextual_risk.py` (OT priority score and tiers), `risk_policy.py` (weights and alert window settings) | Vulnerabilities, Home charts |
| **Attack path analysis** | `attack_paths/` | `attack_path.py` (network graph + cheapest paths) | Attack Paths |
| **Intrusion alerts** | `monitoring/`, `Dashboard/` | `ids_context.py` (alert parsing), `Dashboard/ids_rules.py` (rule details popup) | Alerts |
| **Policy compliance** | `Policy_Compliance/` | `policy_engine.py` (the 8 deterministic rules), `policy_service.py` (run + save), `policy_reviews.py` (analyst review), `policy_gatekeeper.py` (safety check on advice), `policy_predictor.py` (ML assistant) | Policy |
| **Evidence review (analyst CVE judgement)** | `Database/`, `Dashboard/` | `Database/evidence_store.py` (stored judgements), `Dashboard/evidence_api.py` (page + JUDGE API) | Evidence review |
| **Remediation advisor (AI advice)** | `Remediation/` | `remediation_advisor.py` (prompt + model call), `retrieval.py` (evidence + OT standards), `source_records.py` / `source_refresh.py` (NVD records, daily refresh); API in `Dashboard/remediation_api.py` | Remediation |
| **Database** | `Database/` | `db_schema*.sql` (tables), `sync_db.py` (snapshot → PostgreSQL), `file_watcher.py` (runs sync on each new cycle), `graph_projection.py`, `backup_service.py` | — |
| **Web dashboard** | `Dashboard/` | `app.py` (pages + main APIs), `*_api.py` (feature APIs), `security.py` (login, currently disabled), `background_services.py` (watcher + daily refresh) | all |
| **Shared helpers** | `common/` | `pipeline_paths.py` (folders, DB settings), `validation.py` (input checks), `snapshot_io.py` (safe file writes, cycle loading) | — |

### Dashboard page files

| Page | Template (`Dashboard/templates/`) | Script (`Dashboard/static/pages/`) |
|---|---|---|
| Home | `index.html` | `index.js` |
| Assets | `assets.html` | `assets.js` |
| Vulnerabilities | `vulnerabilities.html` | `vulnerabilities.js` |
| Alerts | `alerts.html` | `alerts.js` |
| Policy | `policy.html` | `policy.js` |
| Attack Paths | `attack_paths.html` | `attack_paths.js` |
| Evidence review | `evidence.html` | `evidence.js` |
| Remediation | `remediation.html` | `remediation.js` |

## Supporting folders

| Folder | What it holds |
|---|---|
| `docker/` | Docker testbed: `engine/` (monitoring container), `honeypot/` (simulated devices), `shared/` (cycle output read by the host) |
| `model/` | Trained TF-IDF CVE models (`*.pkl`, not in git) |
| `Data_Processing/`, `Model_Training/`, `Model_Evaluation/` | One-time data cleaning, model training and evaluation |
| `tests/` | Automated tests (pytest, plus JavaScript UI tests in `tests/ui/`) |
| `Testing/` | Integrated/live verification scripts and saved reports |
| `tools/` | Quality checks, source index, scheduled CVE data refresh |
| `docs/` | Test plan, SRS traceability, code quality notes, source index; `project_notes/` holds working notes and the roadmap |
| `Reports/` | Current guides at the top (demo guide, implementation status, formulas, policy review, Suricata rules); `documents/` (FYP report PDF, defence document), `model_evaluation/` (ML metrics), `audits_and_validation/` (bug audits, validation results), `history/` (superseded notes) |
| `Assets/` | Sample monitoring output used by the attack-path tests |
| `archive/` | Superseded local copies are omitted from the maintained public release; use the repository history when historical source context is needed |

## Running things

```powershell
python Dashboard/app.py                                    # dashboard on http://127.0.0.1:5000
python monitoring/docker_backend.py compose up -d --build  # start the monitoring testbed
python monitoring/docker_backend.py compose down           # stop it
python -m pytest -q tests                                  # automated tests
```
