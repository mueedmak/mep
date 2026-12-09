# CAVE-OT implementation and validation status

> Source cleanup and fresh integration results on 4 December 2026 are documented
> in [CODE_CLEANUP_RESULTS_2026-12-04.md](CODE_CLEANUP_RESULTS_2026-12-04.md).
> That report also records the separate private backup and current no-login demo
> configuration. Earlier dated results below remain historical evidence.

Updated 3 December 2026. The local advisory prototype includes the evidence,
inventory, access-control and AI remediation workflows needed for an analyst
demonstration. It remains a simulated plant with explicit evidence limitations.

## Delivered behavior

| Area | Delivered behavior |
| --- | --- |
| Scoring | Version 3 expectations, separate CVSS Environmental results when vectors exist, and expiring contextual bonuses. |
| Evidence | Identity attestations, preserved raw observations, corrected identities for unknown endpoints, patch/lifecycle facts and stale-review detection. |
| Applicability | Preserved NVD CPE constraints, source freshness checks and explicit analyst assessments for complex cases. Identity/source changes invalidate affected reviews. |
| Inventory | Approved, pending and unauthorized states with deduplicated alerts. Inventory approval does not verify identity. |
| Remediation | Real Groq calls, CVE-specific retrieval, ranked preserved advisory passages, plant policy, 150-word summaries and grounding/safety checks. |
| Decisions | JSON review notes, stale-advice detection, regeneration, blocked-approval enforcement and decision history. Current counts exclude stale historical approvals. |
| Access | Viewer/analyst/admin accounts, hashed passwords, analyst/admin TOTP, CSRF, role checks, lockout and a hash-chained HTTP action ledger. |
| Operations | One dashboard process, supervised ingestion, literal environment loading, WSL policy forwarding, bounded stages and encrypted ten-minute PostgreSQL backups. |
| Graphs | Seven-edge path limit, bounded searches retaining eligible alternatives, and costs recomputed after host-side enrichment. Paths represent assumed connectivity. |

## Validation evidence

- `Testing/reports/regression-2026-12-03.xml` records 239 passing tests, including disposable PostgreSQL schemas. Tests exercise source/firmware changes, analyst review, inventory states, access control and remediation decisions. The WSL command tests now isolate the local environment file and explicitly check its mapped path.
- `Testing/reports/live-monitoring-2026-12-03.json` records two fresh cycles, 15 active assets, 187 CVE candidates, 15 policy assessments, 78,304 accumulated Suricata log events and five successful authenticated API checks. The event count is cumulative, not a count of unique attacks or events produced solely during the verification window.
- `Testing/reports/ai-remediation-2026-12-03.json` records one real provider call through evidence, generation, gatekeeping and an audited analyst decision. Its deliberately fictional asset/CVE lived only in a disposable schema. No production finding was confirmed for the test. The 67-word output passed the gatekeeper and the review returned HTTP 200.
- `Testing/reports/component-benchmark-2026-12-03.json` records about 8,171 scoring operations per second and graph computations of about 0.099 seconds at 100 nodes and 0.371 seconds at 500 nodes. These are synthetic component timings, not live detection throughput or accuracy.
- `Testing/reports/browser-review-2026-12-03.json` records authenticated page checks, no uncaught browser exceptions, and a successful asset-text injection check. Screenshots remain private under `.local/ui-review`.
- Encrypted backup restoration passed in a disposable database containing 15 assets, 187 vulnerability associations and 15 policy assessments. Production records were preserved.

The restore checker now handles a fresh database's existing `public` schema with
`--clean --if-exists`, exclusively against its randomly named disposable database.
Failure diagnostics redact the configured password. Verification scripts accept
explicit report paths so a new run does not overwrite a hard-coded historical
date. The remediation prompt now explicitly separates KEV evidence and EPSS's
30-day population prediction from compromise of the particular asset.

Wall-clock jumps appeared in WSL logs. Capture deadlines and stage durations now
use a monotonic clock. A long gap between wall-clock log lines alone is not a
reliable stage-latency measurement.

## Requirements still needing acceptance or evaluation

| Requirement | Status and next evidence |
| --- | --- |
| ML risk classification | The delivered prioritizer is deterministic. Obtain supervisor acceptance of the changed requirement; the optional policy RandomForest solves a different task. |
| Exploitation chains | Graphs model configured connectivity. Exploit prerequisites, permissions and actual chained exploitation are not established. Agree the narrower scope or extend and evaluate it. |
| Real applicability accuracy | An independently labeled device/CVE benchmark is still required. Vendor retrieval and synthetic rule fixtures do not establish it. |
| Remediation quality | A real synthetic integration run is not a quality study. Evaluate actual vendor-supported cases for accuracy, citations, safety, latency and cost. Genuine evidence is needed before confirming real findings. |
| Availability and recovery | Watcher supervision and restore checks do not establish monthly uptime, five-second detection of every failure, 90% automatic recovery or full recovery within 60 seconds. |
| Update and load targets | The five-second debounce was removed. Complete score-to-browser latency and 100-user performance with less than 10% degradation still need measurements. |
| Usability | Browser and interaction tests do not replace the report's first-time-user study. |
| Deployment encryption | Secrets and backups use AES-256-GCM. Production TLS, full disk/database encryption, dedicated database permissions, off-device key custody and production serving remain deployment work. |
| Complete immutable audit | The local action ledger rejects update/delete operations and chains entries. It is tamper-evident, not immutable against a privileged owner, and does not cover every OS event. |

The FYP-1 PDF and old performance reports remain historical evidence. Do not
relabel their numerical claims as current results. Neo4j remains optional future
work. Automatic patching or disconnection is outside the advisory scope.

## Local state

Changes are saved without a commit or push. Credentials, keys, encrypted backups
and screenshots are ignored under `.local`. Follow `DEMO_GUIDE.md` for startup
and presentation. The pre-implementation plan remains in `REMAINING_WORK_PLAN.md`.
The temporary demonstration authentication bypass was disabled on 3 December;
normal account, TOTP and CSRF protections are enabled again in the local `.env`.
