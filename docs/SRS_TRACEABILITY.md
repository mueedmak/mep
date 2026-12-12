# SRS implementation traceability

Source: `FYP1-FinalReport-S26-063-D-CAVE-OT.pdf`, Chapter 2. Functional requirements
are on PDF pages 17–19 (printed pages 12–14); non-functional requirements continue
through PDF page 21 (printed page 16). Module prefixes below disambiguate the
report's repeated FR1/FR2 labels. Status describes evidence, not certification.

| SRS IDs | Delivered implementation and verification | Status / limitation |
| --- | --- | --- |
| M1-FR1, FR2 | `monitoring/smart_discover.py`, `monitoring/cave_monitor.py`; live monitoring checks | Implemented in an isolated simulation; real plant non-interference not established |
| M1-FR3, FR4, FR6 | Evidence/inventory ledger, approved/pending/unauthorized states and alerts; evidence/database tests | Implemented; configured names alone do not verify real identity |
| M1-FR5 | `Policy_Compliance/policy_engine.py`, protocol/zone checks | Implemented for supported project rules |
| M2-FR1 | CVE retrieval, preserved NVD source records and product constraints | Implemented; real applicability accuracy still needs independent labels |
| M2-FR2, FR4, FR5 | `risk_scoring/contextual_risk.py`, `risk_scoring/cvss31.py`, versioned evidence ingestion | Implemented custom prioritization; exact bonus weights lack external normative support/calibration |
| M2-FR3 | Current tier classification is deterministic | Original ML risk-classification requirement is not delivered; supervisor acceptance or a separately evaluated implementation is needed |
| M3-FR1–FR5 | Shared deterministic policy service, violations, advisory actions and review audit; policy/database tests | Implemented for supported rules; not complete industrial-framework compliance |
| M4-FR1, FR4, FR5 | NetworkX graph, seven-edge bound, dashboard and graph tests | Implemented potential connectivity paths |
| M4-FR2, FR3 | Connectivity paths annotated with findings | Partial: exploit prerequisites, permissions and chained exploitation not established |
| M5-FR1–FR5 | Dashboard, ranked findings, graph/policy/remediation and summary views; UI/API tests | Implemented prototype views; performance/usability claims need separate evidence |
| REL-1, REL-2 | Service state, supervised watcher and bounded stages | Partial: no month-long 99.5% uptime or complete five-second failure-detection study |
| REL-3 | Ten-minute encrypted backups and disposable restore checks | Partial: periodic backups cannot alone guarantee zero data loss |
| REL-4, REL-5 | Watcher restart and tested database restoration | Partial: 90% recovery in 30 seconds/full recovery in 60 seconds not established |
| USE-1 | Ranked vulnerabilities directly accessible from dashboard navigation | Implemented navigation; verify complete assigned user journeys |
| USE-2 | Readability improvements and projection mode | User study of 90% first-time users within five minutes still required |
| USE-3 | Seven-edge path limit and node-link visualization | Implemented; see graph/browser tests |
| USE-4 | Plain-language recommendation summary limited to 150 words with technical evidence | Implemented; output schema and AI integration checks |
| USE-5 | Browser interaction checks | Less-than-one-second interaction target not comprehensively measured |
| PER-1 | Synthetic scoring component benchmark | Component result only; not a 50-assets/second integrated ingestion measurement |
| PER-2 | Completed-cycle watcher ingestion and dashboard refresh | Two-second end-to-end score-to-browser guarantee not established |
| PER-3 | Synthetic graph timings at 100/500 nodes | Measured component evidence; representative topology/load still needed |
| PER-4, PER-5 | Local browser smoke checks | No controlled 10-Mbps three-second load or 100-user/10%-degradation study |
| SEC-1, SEC-4, SEC-5, SEC-6 | RBAC, TOTP, CSRF and lockout implementations; isolated security tests | Implemented controls, but intentionally disabled in the current local demo configuration at the user's request |
| SEC-2 | AES-256-GCM enrollment secrets/backups and password hashing | Partial: full sensitive storage encryption and deployment TLS remain outstanding |
| SEC-3 | Hash-linked append-only application action ledger | Partial: tamper-evident, not immutable to a privileged database owner; not every OS event covered |

## Scope controls

The cleanup does not silently change algorithms, claim missing evidence, enable
automatic device remediation, or relabel historical results. In particular,
`Reports/FORMULA_SOURCE_AUDIT_2026-12-04.md` remains the current warning about
unsupported numerical weights. Refactoring source cannot resolve those research
and scope decisions by itself.

NIST/FIRST rationale and international-standard scope must be cited precisely.
Do not imply that a Python lint rule, a synthetic test, or a passing application
workflow establishes IEC/ISO certification or validates a custom risk equation.
