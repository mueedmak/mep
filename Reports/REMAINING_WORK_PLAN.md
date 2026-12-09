# CAVE-OT remaining work plan

> The resumed implementation is documented in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md). The material below preserves the earlier pause or pre-implementation plan.

Assessed on 1 December 2026 against the current checkout and the FYP-1 report. The core prototype is implemented. Completion requires closing the evidence and requirements gaps, validating the integrated system, and updating the final report to describe the delivered behavior accurately.

## Verified baseline

- The main runtime includes asset discovery, general and OT CVE retrieval, conservative applicability checks, version 3 contextual scoring, anomaly detection, potential attack paths, deterministic policies, analyst reviews, and guarded remediation APIs.
- The six local CVE artifacts exist. The general corpus contains 212,692 records and the OT corpus contains 5,950 records. Neither saved corpus includes full CVSS vectors or preserved CPE matches. No raw files were found directly under `NVD_Data/`.
- The initial database inspection found 15 assets, 187 potential asset/CVE associations, zero confirmed associations, and zero assets with verified identity. These were saved observations before starting the new monitoring run.
- The default regression run returned 203 passed, 8 failed, and 8 skipped. All failures are in `tests/test_risk_formula.py`, whose expectations describe the retired version 2 formula and thresholds.
- A separate live PostgreSQL run passed all 9 tests in `tests/test_policy_database_flow.py`, using disposable schemas.
- The configured Groq provider authenticated, reported the configured model available, and returned output accepted by the remediation schema. This verifies provider connectivity, not the quality of an asset-specific recommendation.
- Docker images were rebuilt from the current source and both testbed containers started. Fresh monitoring verification passed with two new complete cycles, 15 discovered and active assets, 187 CVE candidate associations, 1,537 real Suricata log events, and HTTP 200 from all five checked APIs. Results are saved in `Testing/reports/live-monitoring-2026-12-01.json`. The fresh snapshot identifies the scorer as `cave-ot-3`.
- The controlled container-local IDS probe passed: a Modbus read did not produce a write-attempt alert, while a Modbus write did. It targeted the canned simulation endpoint only.

## Priority 1 Complete the evidence verification workflow

The remediation API correctly requires confirmed applicability, but discovery always marks inventory identity and firmware unverified. The dashboard has no implemented evidence-verification route, and legacy model records cannot confirm applicability. The current data therefore cannot support a normal analyst journey from discovery to a newly generated recommendation.

1. Add an analyst workflow for verified vendor, product, firmware, evidence source, verification time, and reviewer. Keep observed data separate from analyst evidence so the next scan cannot overwrite verified facts.
2. Support patch-date and vendor lifecycle evidence with the same provenance. Unknown values must remain unknown.
3. Add a reviewable applicability assessment with preserved evidence, a rationale, and invalidation when device identity, firmware, or the applicable advisory changes. Re-evaluate policy and remediation eligibility after verification.
4. Recover original NVD records or retrieve authoritative records for the demonstration assets. Preserve full CVSS vectors, vulnerable CPE entries, range inclusivity, and configuration complexity through processing and model generation.
5. Back up the existing models before rebuilding. Record data cutoff, processing version, hashes, and dependency versions. Recovered CSVs cannot reconstruct omitted source constraints.

Acceptance: an analyst can verify a supported finding, generate advice, review its evidence and safety verdict, and approve/reject/defer it. A subsequent scan preserves valid analyst evidence; changed firmware invalidates affected assessments. No database edits or fabricated confirmation are needed for the demo.

## Priority 2 Align tests and documentation with version 3

1. Replace retired CIA-weighting and tier expectations in `tests/test_risk_formula.py` with independently calculated expectations for the documented version 3 contract. Keep coverage for missing vectors, null CIA, score boundaries, and input validation.
2. Retain the dedicated standards tests and the separation between CVSS Environmental severity and custom operational priority.
3. Update the old roadmap, structure manifest, validation checklist, and final report where they claim that attack paths or remediation are absent, or that arbitrary CIA percentages are standards requirements.
4. Consolidate supported startup instructions. The complete-system batch script currently calls native Docker and starts a watcher separately, while the selected backend is WSL and the dashboard already starts a watcher.
5. Make environment configuration behavior explicit. A `.env.example` is present, but the current path module reads process environment variables rather than loading a `.env` file itself.

Acceptance: the supported regression suite passes, fresh setup instructions work on another machine, and documentation identifies one current runtime and scoring contract.

## Priority 3 Close functional requirement gaps

| Requirement area | Current behavior | Remaining deliverable |
| --- | --- | --- |
| Approved inventory and unauthorized assets | Unknown endpoints are retained; configured assets are seeded. | Explicit approved, pending, and unauthorized asset states, comparison rules, and deduplicated discovery alerts with an analyst workflow. |
| Risk classification | Deterministic custom score and thresholds. | Record the deviation from the report's ML risk-classifier requirement and obtain supervisor agreement, or implement a separately evaluated classifier if it remains required. The optional policy RandomForest solves a different task. |
| Attack correlation | Dijkstra paths on configured bidirectional connectivity, annotated with risk. | Add an explicit maximum of seven steps, document step semantics, and represent exploit preconditions if claiming vulnerability chaining. Otherwise identify the output as potential connectivity paths and agree the narrower scope. |
| Remediation retrieval | Local CVE descriptions plus asset, path, and policy context. | Retrieve relevant vendor advisories and approved policy guidance with provenance, citations, version/date, and unsupported-claim handling. A vector database is an implementation option, not an end in itself. |
| Recommendation presentation | Structured advice and safety fields. | Enforce the report's summary limit of 150 words and retain technical evidence separately. |
| Reporting | Dashboard summaries, charts, policy and remediation views. | Validate the required reporting journey and add an export only if the final agreed scope requires it. |

Acceptance: each functional requirement has an implementation reference, a test or demo scenario, and a delivered, changed, or deferred status. Agreed changes are reflected in the final report.

## Priority 4 Meet or revise the security and reliability requirements

The FYP-1 report includes authentication, role-based authorization, MFA, login lockout, encrypted transport/storage, comprehensive immutable audit logs, ten-minute backups, recovery targets, and uptime requirements. The local prototype does not establish those guarantees.

1. Add authenticated viewer, analyst, and administrator roles, enforce permissions on every write route, and replace self-reported reviewer names with authenticated identities.
2. Protect browser write operations against CSRF. Implement login throttling and the required lockout behavior; add MFA if it remains in the agreed scope.
3. Define and implement deployment TLS, database access, secret handling, and storage-encryption responsibilities. Database access currently succeeds without a password supplied by the application; inspect the local PostgreSQL authentication policy before claiming password enforcement.
4. Expand audit coverage and define tamper resistance. Append-only application behavior does not make a database ledger immutable to privileged modification.
5. Add scheduled database backups, a tested restore procedure, monitoring of failed pipeline stages, and process recovery. Preserve existing data while testing failures.

Acceptance: security tests exercise unauthorized writes and role boundaries; a backup is restored into a separate database; recovery and fault detection times are measured. Any target excluded from the prototype must be explicitly revised with the supervisor.

## Priority 5 Produce independent evaluation evidence

1. Create a labeled device/CVE applicability benchmark with affected, unaffected, ambiguous, unsupported-version, and wrong-product cases. Report precision and recall separately from vendor retrieval metrics.
2. Compare prioritization against a CVSS-only baseline and review sensitivity to project weights. Clearly label synthetic judgments and avoid treating heuristic scores as probabilities.
3. Evaluate anomalies with controlled normal traffic and injected changes; report false positives, warm-up behavior, and detection delay.
4. Evaluate grounded remediation for factual support, citation correctness, OT suitability, gatekeeper false acceptance/rejection, latency, and cost. An LLM's stated confidence is not calibrated evidence.
5. Measure the report's targets: 50 assets per second for scoring, two seconds from score completion to dashboard update, attack analysis at 100 and 500 assets, page loading, 100 concurrent users, and usability. The watcher's five-second debounce already indicates that the two-second update target needs an implementation change or an agreed revision.
   Live logs also showed an anomaly stage taking approximately 110 seconds during this run. Profile stage durations, resource contention, and model startup before claiming a ten-second complete cycle; the loop sleeps ten seconds after work finishes.
6. Run a longer monitoring session and controlled restarts. Keep results tied to source commit, model hashes, runtime versions, testbed size, and measurement method.

Acceptance: every numerical claim in the final presentation has reproducible evidence and a defined scope. Historical metrics remain labeled historical.

## Recommended implementation order

1. Establish the fresh live baseline and preserve its results.
2. Repair stale tests and startup/documentation inconsistencies.
3. Build evidence verification and refresh the source records needed for the demonstration.
4. Complete one genuine analyst journey through remediation and policy review.
5. Add approved-inventory handling and improve attack-path and retrieval behavior.
6. Implement the agreed security and recovery scope.
7. Run evaluation, usability checks, and the final demonstration rehearsal.
8. Update the requirements matrix, architecture diagrams, results, limitations, installation guide, and presentation.

Neo4j is future work in the FYP-1 report. PostgreSQL and NetworkX already support the current demonstration; add Neo4j only if the supervisor still requires it or a concrete graph-query need justifies it. Automatic device patching or disconnection would change the advisory scope and is not needed for this plan.
