# CAVE-OT FYP report review

Reviewed: 6 December 2026. Input: `D:/Downloads/Project_Title__3_.zip`.

## Verdict and review scope

The report is a useful draft, but needs substantive corrections before final submission. The highest priorities are a reproducible scoring method, measured evaluation results, and consistency with the promised SRS and implemented workflows.

This review compares the extracted LaTeX source with the implementation, original SRS traceability material, and saved testing evidence. The original ZIP was not modified. Instructions and build scripts inside the attachment were treated as document content, not authorization to execute them.

Static checks found no missing citation keys, referenced images, reference labels, or duplicate labels. Native sequence and state figures were visually inspected. Final PDF pagination, typography, cross-reference resolution and bibliography rendering remain **unverified**: a safe Tectonic build failed because the required TeX bundle was not cached and could not be downloaded. This is an environment failure, not a demonstrated source compilation error. See `static-checks.json` and `build/compile-console.log`.

## 1. Critical: the scoring method is still a black box

**Location:** `source/sections/chapter4.tex`, lines 49–72, especially `CalculateContextualRisk(...)` at line 65.

Listing inputs and calling a named function does not explain how a score is calculated. The report lacks the equation, coefficients, normalization, thresholds, a numerical example, and evidence supporting the combination. Citing FIRST CVSS, EPSS and CISA supports the meaning of those inputs; it does not establish the project's weighted formula as an international standard.

The current implementation in `contextual_risk.py` and `risk_policy.py` combines:

- Severity: valid full CVSS v3.1 Environmental score where available, otherwise reported CVSS.
- Base contribution: `severity × (0.5 + 0.5 × criticality)`.
- Exploitation contribution: `0.75 × EPSS + 0.75 if KEV-listed`.
- IDS contribution: `1.5 × min(weighted_alert_count / 30, 1)`.
- Confirmed anomaly contribution: `anomaly_score × 1`.
- Display: sum, capped at 10 and rounded to one decimal place.

These multipliers, caps, alert weights and thresholds are project choices. They must not be described as prescribed by NIST, FIRST or IEC 62443. Document exact ranges and missing-data handling from the code as well.

**Required correction:** publish the precise versioned calculation, a worked example, and a provenance table distinguishing published definitions from project assumptions. Either present the combined score explicitly as an experimental prioritization heuristic and validate it independently, or use a published severity calculation and present threat/context signals separately. More citations alone cannot validate arbitrary coefficients. Existing supporting audit: `Reports/FORMULA_SOURCE_AUDIT_2026-12-04.md`; implementation explanation: `Reports/FORMULAS.md`.

Primary sources:

- [FIRST CVSS v3.1 User Guide, section 2.1](https://www.first.org/cvss/v3.1/user-guide#2-1-CVSS-Measures-Severity-not-Risk): CVSS measures severity, not the entirety of risk.
- [FIRST CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document): published metric definitions and Environmental equations; these do not prescribe the project's additional weighted sum.
- [FIRST EPSS](https://www.first.org/epss/): EPSS estimates exploitation probability over the next 30 days; it is not a consequence or asset-criticality score.
- [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): evidence of known exploitation, not a prescribed numerical bonus.

## 2. Critical: expected tests are presented without actual results

**Location:** `source/sections/chapter4.tex`, lines 218–267. The chapter ends with a table of scenarios and expected results. It does not provide actual outcomes, pass/fail status, execution dates, test environment, measured latency, baselines or evidence identifiers.

**Required correction:** add an evaluation section with environment and versions, test cases, expected and actual results, evidence paths, failures/limitations, and requirements coverage. Include meaningful negative and integration cases: unavailable provider, malformed output, stale finding, rejected advice, unavailable evidence, duplicate ingestion and restore failures.

Saved local evidence available for a dated results table:

| Evidence file under `Testing/reports/` | Recorded result | What it establishes |
| --- | --- | --- |
| `cleanup-final-2026-12-04.xml` | 239 passed; zero failures, errors or skips | The recorded automated suite passed on that run |
| `refactor-equivalence-2026-12-04.json` | 1,000 policy and 1,000 applicability synthetic comparisons; no mismatches | Refactoring preserved compared behavior; not domain accuracy |
| `cleanup-live-2026-12-04.json` | Two fresh cycles; 15 assets; 187 candidate CVEs; 14 active findings; five APIs returned 200 at capture | Local integration snapshot; candidates are not confirmed vulnerabilities |
| `cleanup-ai-2026-12-04.json` | One real provider call, 69-word response, ALLOW verdict, audited decision returned HTTP 200 | A disposable fictional finding exercised the advisor workflow; not advice-quality validation |
| `cleanup-backup-2026-12-04.json` | Disposable restore: 15 assets, 187 associations and 15 policy records | The tested restore path worked; not a universal recovery guarantee |

These are saved 4 December results, not new executions for this review. Passing software tests does not establish risk-model accuracy, operational safety, uptime or compliance. Do not invent measurements or turn synthetic comparisons into accuracy percentages.

## 3. High: the SRS changes need an explicit approval record

**Locations:** `source/sections/chapter2.tex`, contextual analysis around line 174, performance lines 309–319 and security lines 327–341. Compare the original `FYP1-FinalReport-S26-063-D-CAVE-OT.pdf`, printed pages 12–16, and `docs/SRS_TRACEABILITY.md`.

The revised requirements omit or materially change original promises, including the ML high/medium/low classifier, exploitation-chain correlation, numerical throughput/latency and concurrency targets, availability/recovery guarantees, and explicit RBAC/MFA/encryption/audit requirements.

The revised scope may be more realistic, but silently replacing the original requirements does not demonstrate delivery against the agreed scope.

**Required correction:** add an original-to-current requirements table: delivered, partially delivered, deferred or replaced, with implementation/test evidence and the reason for each change. Record supervisor acceptance where scope changes require it. Describe rule-based prioritization and anomaly detection accurately; do not call these a trained risk classifier.

## 4. High: three different decision vocabularies are conflated

**Locations:** `source/sections/chapter2.tex:228`, `chapter3.tex:416`, `chapter4.tex:164`, plus state and sequence diagrams.

| Concept | Implemented values |
| --- | --- |
| Policy-engine recommendation | APPROVE, RESTRICT, REMEDIATE, NEEDS_REVIEW |
| Advice gatekeeper verdict | ALLOW, BLOCK, NEEDS_REVIEW |
| Remediation review status | PENDING, APPROVED, REJECTED, DEFERRED |

The report uses policy actions as human remediation decisions. Actual review statuses are in `Dashboard/remediation_api.py`; gatekeeper verdicts are in `policy_gatekeeper.py`.

**Required correction:** use these terms consistently in requirements, algorithms, UI descriptions and diagrams. Explain confirmed/current-finding eligibility, stale-input detection, approval-time checks and the audit record. Replace claims of universally “SAFE” output with “passes the implemented checks.” Human approval is not proof that an action is operationally safe.

## 5. High: algorithm descriptions omit consequential implementation details

**Locations:** `source/sections/chapter4.tex:19–47`, `74–98`, and `131–160`.

- **CVE matching:** explain the OT/general corpus merge, name/vendor candidates, CVE deduplication, CPE version boundaries and preservation of unknown/potential applicability. Text similarity alone is not confirmed applicability.
- **Anomaly detection:** document the actual baseline/window, minimum samples, Isolation Forest configuration, deviation guard, consecutive confirmation and exclusion of anomalous samples from baseline updates. The project's suspicion value is not automatically a calibrated probability.
- **Potential paths:** explain the configured topology assumptions, bidirectional links where used, seven-edge bound and inverse-risk traversal cost. A possible topology path is not an observed exploit chain or demonstrated lateral movement.

**Required correction:** make pseudocode sufficiently specific to reproduce the implemented decisions. Give algorithm versions and parameters; cite published algorithms separately from custom guards and thresholds. Avoid replacing the explanation with generic function names.

## 6. High: architecture and data provenance need correction

**Locations:** `source/sections/chapter3.tex:25–49`, database section 319–370, watcher descriptions around 333/387.

The monitoring engine analyzes traffic, derives discovery/anomaly/CVE/risk/path results, then produces a complete checksummed snapshot. The host watcher ingests snapshots into the database, with evidence reassessment, policy and path refresh. The watcher is a file-ingestion component, not the packet sensor. Advice generation is on demand.

Distinguish observed network attributes from configured vendor/product/firmware identity and analyst-verified identity. `smart_discover.py` explicitly marks configured identities unverified. Otherwise the report can make vulnerability applicability appear more certain than the evidence supports.

PostgreSQL stores assessment data, but account/audit storage also uses local SQLite, and models/manifests/history/backup material have separate file persistence. Add an implemented ERD with keys and evidence/version relationships, plus a deployment diagram identifying Windows, WSL, containers, sensor, watcher and dashboard boundaries.

## 7. Medium: external interface descriptions do not match the actual ingestion paths

**Location:** `source/sections/chapter4.tex:203–213` and sequence diagram.

- The table says Suricata EVE JSON; current parsing uses Suricata `fast.log` via the IDS ingestion code.
- EPSS ingestion uses the downloaded compressed scores CSV and prepared corpora. Do not imply the FIRST API is queried for every analysis cycle unless that path is implemented and demonstrated.
- Separate NVD/CISA/EPSS dataset refresh from per-cycle local analysis. The sequence diagram currently implies live source calls during each cycle.
- Describe Groq as an external generation provider, identify the configured model in the experiment, and record model/date/settings with results. A provider name is not a reproducible model identifier.

## 8. High: security claims need configuration and evidence qualifiers

The local demonstration was configured with authentication disabled at the user's request. Security features existing in code do not establish that the current demo enforces them.

**Required correction:** state which configuration each test used. Demonstrate authorization/MFA/CSRF in an authentication-enabled configuration before claiming enforcement. Distinguish application protections, deployment TLS, storage encryption and tamper evidence. Do not equate local tamper detection with immutable storage or claim certification from a framework mapping.

## 9. Medium: diagrams are difficult to read and contain workflow errors

**Locations:** `source/sections/chapter3.tex:274–275` and `291–292`; `images/cave_ot_sequence.png` and `images/cave_ot_state.png`.

The native images have dark backgrounds, dense labels and extreme portrait proportions. The sequence includes eight lifelines and many messages. Fitting these images to the configured page-height limits will shrink labels substantially. This readability concern is based on native-image inspection and LaTeX sizing, not a verified rendered page.

**Required correction:** split monitoring/ingestion, evidence review and remediation review into separate diagrams. Use a light background and vector PDF output with readable labels. Include BLOCK, REJECTED, DEFERRED and stale-evidence paths and correct the ordering and vocabularies described above.

## 10. Medium: bibliography, front matter and submission completeness

- Nine bibliography entries are uncited: `bootstrap`, `chartjs`, `epss_paper`, `flask`, `groq`, `nvd`, `postgresql`, `scikitlearn`, `suricata`. Normal BibTeX output will omit uncited entries. Cite sources where used; merely storing entries in `bib.bib` is insufficient.
- Use exact IEC 62443 parts and relevant clauses for claims, with a clear distinction between a mapping and conformity. A general series overview does not validate a formula or certify the product.
- Add the CVSS User Guide citation specifically for the severity-versus-risk distinction.
- The abstract is commented out and the appendix is empty. Add a factual abstract with measured results and limitations; use appendices for full test cases, traceability and source mappings.
- The referenced figures are architectural diagrams; include a small number of real, anonymized application screenshots showing evidence review and remediation decisions.
- Record software versions, dataset cutoffs, model identifiers and source revision for reproducibility.
- Check unused template metadata before submission; not every configured placeholder necessarily renders.
- The chapter 1 comparison table around line 52 may slightly exceed the available text width once padding and borders are included. This is a static estimate requiring PDF verification.

## Recommended revision order

1. Resolve scoring presentation and provenance, then document scope changes against the original SRS.
2. Correct decision states, architecture, ingestion descriptions and evidence-confidence language.
3. Add actual dated test results and requirements coverage, with explicit limitations.
4. Rebuild readable diagrams, add screenshots, abstract and supporting appendices.
5. Compile the final PDF and inspect every page, references, figure labels, tables and bibliography before submission.

The report should describe the tested product precisely. It should not repair missing validation by making stronger wording or adding unrelated framework citations.
