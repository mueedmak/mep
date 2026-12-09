# CAVE-OT

Context-Aware Vulnerability Engine for a simulated OT/ICS water-treatment plant.

See [implementation status](Reports/IMPLEMENTATION_STATUS.md) for current results
and remaining requirements, and the [demo guide](Reports/DEMO_GUIDE.md) for the analyst workflow.

For final evaluation, use the [code-quality guide](docs/CODE_QUALITY.md),
[source index](docs/SOURCE_INDEX.md), [SRS traceability](docs/SRS_TRACEABILITY.md),
[test plan](docs/TEST_PLAN.md), and [presentation walkthrough](docs/EVALUATION_PRESENTATION.md).
The pre-cleanup source is preserved in a separate private backup repository;
cleanup commits must not be pushed to the original repository.

## Current behavior

The engine captures simulated traffic, records observed endpoints, retrieves candidate CVEs, applies conservative product/firmware applicability checks, calculates a custom contextual risk score, and generates potential paths under configured topology assumptions. Complete monitoring cycles are atomically published to `docker/shared/snapshot.json`; the host validates and ingests each cycle into PostgreSQL, evaluates deterministic plant policies, and displays results through Flask.

- Device vendor/product/firmware supplied by the testbed inventory are explicitly marked configured and unverified. Unknown TCP service endpoints are retained.
- Text similarity is candidate retrieval, not vulnerability confirmation. Automatic confirmation requires verified identity and preserved simple vulnerable CPE/version constraints. Complex cases require a separate, source-backed analyst assessment of all prerequisites. Identity or source changes invalidate the corresponding review.
- Policy results include pass, fail, unknown, and not applicable per rule. Patch age, encryption, and lifecycle data are never fabricated. An explicit plant rule prohibits OT protocols such as Modbus in the IT zone; ML cannot override that failure. Decisions are APPROVE, RESTRICT, REMEDIATE, and NEEDS_REVIEW; restrictions are analyst recommendations, not device enforcement.
- The review queue prioritizes failures on critical assets, then other failures, missing evidence, and passing assets, with direct links to remediation.
- The RandomForest is an optional historical advisory experiment. It is not required to run policy checks.
- Contextual risk is a custom prioritization score, version `cave-ot-3`, not official CVSS Environmental scoring. Complete v3.1 vectors provide a separate FIRST Environmental result; missing vectors leave it unavailable. See [Reports/FORMULAS.md](Reports/FORMULAS.md) for verified standards mappings and project policy assumptions. CVSS severity is retained separately; unknown CIA evidence stays null.
- IsolationForest evaluates against the previous accepted baseline; normal samples have zero anomaly suspicion. Unconfirmed anomalies do not boost live risk. IDS contributions use timestamped recent-window events weighted individually; old cached events are rechecked and expired. Uncapped priority totals distinguish findings tied at 10.
- Remediation requires confirmed CVE applicability, an external Groq key, retrieved local CVE context, deterministic safety checks, and human review. The server rejects blocked approvals and rechecks current evidence. Recommendations do not configure devices.
- Testbed services use simplified fixed protocol replies. Port 443 currently serves a plaintext HTTP simulation and is not evidence of TLS. Paths assume configured bidirectional reachability and do not prove exploitability.

## Model files (not in git)

The six trained `.pkl` artifacts in `model/` are excluded from version control (too large, regenerable). Without them the CVE discovery and risk scoring steps will not run.

To regenerate from scratch:

```powershell
# 1. Download NVD data into NVD_Data/ and EPSS scores into Datasets/
# 2. Clean and process
python Data_Processing/data_processor.py
# 3. Train — produces the 6 .pkl files in model/
python Model_Training/model_trainer.py
```

Alternatively, copy the pre-built `.pkl` files from the VM shared folder or a team member's machine into `model/`.

The policy classifier lives separately in `Policy_Compliance/models/` and is also gitignored. Retrain with `python Policy_Compliance/policy_model_trainer.py`.

## Environment variables

Copy `.env.example` to `.env` and fill in your values:

```powershell
copy .env.example .env
# then edit .env with your PostgreSQL password and optional Groq key
```

Required at minimum: `CAVE_OT_DB_PASSWORD`. All other variables have sensible defaults for a local setup. See `.env.example` for the full list.

Host processes load literal settings from the root `.env`; process environment
values take precedence. The Docker wrapper forwards selected engine policy
settings into WSL and supplies the root `.env` to Compose. The password setting
does not configure PostgreSQL authentication: configure a suitable database role
and server policy for a new deployment.

## Run on the Windows host

Requires Python 3.11+, local PostgreSQL, and a working Linux container engine. This checkout selects the already-installed Docker Engine in WSL Ubuntu through `docker/backend.json`; Docker Desktop data is preserved. Set backend to `native` to return to Docker Desktop once its Windows socket issue is repaired. The WSL backend maintains a hidden project-owned session while monitoring runs, preventing WSL idle shutdown; `python docker_backend.py compose down` releases it.

```powershell
python -m pip install -r requirements.txt
# First-time database initialization:
psql -U postgres -c "CREATE DATABASE cave_ot;"
psql -U postgres -d cave_ot -f Database/db_schema.sql
psql -U postgres -d cave_ot -f Database/db_schema_policy.sql
psql -U postgres -d cave_ot -f Database/db_schema_remediation.sql
python Database/migrate_audit_fixes.py
python docker_backend.py compose up -d --build
python Dashboard/app.py
```

Open http://127.0.0.1:5000. Access control is enabled by default. First startup
creates `.local/admin-bootstrap.txt` containing the generated administrator
password and TOTP enrollment secret. Enroll it in an authenticator, secure the
credentials, then remove the bootstrap file. Never commit `.local`.

The dashboard owns a supervised watcher and encrypted ten-minute database
backups. Stored scans remain readable when monitoring stops. Do not start a
second watcher. `run_complete_system.bat` starts this same supported configuration.

Connection variables: `CAVE_OT_DB_HOST`, `CAVE_OT_DB_PORT`, `CAVE_OT_DB_NAME`, `CAVE_OT_DB_USER`, `CAVE_OT_DB_PASSWORD`. The default database user is postgres; set `CAVE_OT_DB_PASSWORD` in your environment before connecting. `CAVE_OT_RUNTIME_DIR` overrides the host shared folder. `CAVE_OT_ENGINE_DIR` overrides engine runtime paths for VM/replay use; `CAVE_OT_DOCKER=1` selects container paths. The dashboard binds to loopback without debug mode by default.

## Training and provenance

`Model_Training/model_trainer.py` fits a general TF-IDF index and an OT index with shared vocabulary. Vendor/product weighting repeats separate tokens. Existing corpora can be recovered with `python Model_Training/rebuild_from_corpus.py`; original models are backed up and recovered CSVs receive provenance metadata. This does not reconstruct missing CPE constraints or policy labels. No new accuracy claim is made without independent labeled applicability evaluation.

`Data_Processing/data_processor.py` preserves vulnerable CPE entries, inclusive/exclusive bounds, and a conservative flag for simple configurations. Preserve these fields through cleaning and training. More complex AND/negated applicability is reported for review.

## Verify

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest tests -q -p no:cacheprovider
$env:CAVE_OT_TEST_DB='1'
python -m pytest tests -q -p no:cacheprovider
```

Database integration tests create and remove disposable schemas and never modify production records. Regression coverage includes invalid scores, firmware boundaries, missing evidence, deterministic policy/API/database flow, violation/alert idempotency, snapshot corruption, remediation contracts, and blocked approvals. Live Docker/Suricata tests require a functioning host engine; a stopped engine is not a successful live test.

The audit repair migration preserves pre-repair rows in `audit_repair_archive`, repairs orphaned compliance references and duplicated rule seeds, restores the foreign key, removes artificial port-zero padding, and marks old similarity associations unverified.

## Analyst policy review

The policy page separates automatic recommendations from named analyst decisions.
Rule counts replace the coverage percentage. An approval exception needs an explicit
acknowledgment and rationale; it does not turn failed checks into passes. Reviews
are retained during automatic evaluation and marked for revalidation when policy
evidence changes. With access control enabled, reviewer identity comes from the
authenticated session. Authentication is disabled explicitly for isolated tests.

The normal evidence migration creates the ledger. Explicit setup is also available:
`python Database/migrate_policy_reviews.py`. See
[Reports/POLICY_REVIEW_EXPLAINED.md](Reports/POLICY_REVIEW_EXPLAINED.md).

## Unassessed graph nodes

N/A means no scored CVE evidence, not measured zero risk. The graph still models
configured connectivity. Its heuristic charges outgoing edges by
`1 / max(source_node_risk_score, 0.01)`: an unassessed zero placeholder costs 100.
A path sums its edges; the final target's score is not charged unless it is traversed
as a source for another edge. These costs are assumptions, not exploit probabilities.

## Deployment provenance

For the 2 December 2026 rebuild and authenticated checks, see
[implementation status](Reports/IMPLEMENTATION_STATUS.md). Cached NVD sources
can now provide host-side CPE/vector evidence without replacing legacy models.

### Historical deployment

The monitored demo inspected on 2026-10-09 ran `cave-ot-2` with the updated policy
and display features. This source release includes `cave-ot-3`; its engine changes
take effect after rebuilding/redeploying Docker. Older live/synthetic test reports
remain historical evidence and do not certify the new scorer's live performance.
Missing model vectors require corpus regeneration before Environmental scoring is
available. Deployment and source version must be distinguished in presentations.

## Evidence and AI remediation

Use **Evidence review** for inventory decisions, identity corrections and verified
patch/lifecycle facts. Raw observations are retained separately. Inventory approval
alone does not establish vulnerability applicability. Retrieve NVD sources and
preserve relevant vendor advisory passages. Source freshness uses a configurable
30-day project review interval, not a standards requirement.

Simple CPE bounds are evaluated automatically. A qualified analyst can assess
complex applicability with a citation, rationale and verified prerequisites.
The remediation page retrieves that evidence, ranked advisory passages, policy
and potential paths for the Groq model. Summaries are limited to 150 words.
Grounding warnings require review; unsafe or stale advice cannot be approved.
Decisions never configure devices.

```powershell
python Remediation/refresh_sources.py --limit 10
python Database/backup_service.py --verify-restore
python Dashboard/manage_users.py analyst1 --role analyst
```

Backups use AES-256-GCM and require `.local/backup.key` for recovery. Preserve
that key and account/session material securely off the laptop. Local encrypted
dumps do not establish full database encryption or zero-data-loss recovery.
