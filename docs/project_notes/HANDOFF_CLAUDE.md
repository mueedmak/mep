# CAVE-OT project handoff for Claude

**Prepared:** 9 December 2026 (Asia/Karachi)  
**Workspace:** `A:\LATEST_FYP_MIDEVAL\FYP`  
**Project:** CAVE-OT, a simulated water-treatment OT monitoring and vulnerability-prioritization FYP.

Use this as operational context. It records verified observations, earlier reports, current edits, and open checks. Do not treat an earlier passing test as validation of later code changes.

## 1. What the project does

CAVE-OT is a student prototype that models a water-treatment plant using simulated services. Its main path is:

1. Discover configured services/assets on localhost testbed ports.
2. Map observed product/service evidence to CVE records using local general and OT TF-IDF artifacts plus source lookups.
3. Preserve uncertain applicability instead of asserting that a CVE affects an asset without adequate identity/version evidence.
4. Calculate CVSS Environmental metrics and a separate project-defined operational priority. EPSS, KEV, asset criticality, IDS, and anomaly context contribute according to project code/policy; none should be described as an international-standard formula.
5. Surface inventory, CVE findings, monitoring/IDS events, policy checks, attack-path analysis, evidence review, and guarded AI remediation advice in a Flask dashboard backed by PostgreSQL.

This is a **simulation/testbed**, not a production OT deployment, certified security product, physically representative water-process model, or validated industrial IDS. The honeypot listener uses canned responses, and current simulated traffic does not model actual PLC process control or operator authentication.

## 2. User priorities and standing instructions

- Support technical claims with authoritative sources, especially formulas, detection rules, and standards. Be explicit where values are project choices.
- Do not fabricate industrial rules, attack success, source evidence, CVE applicability, process consequences, or standards compliance.
- Do not push to the original `AmnaAsifSaleem/FYP` repository. The user previously asked that the work be backed up to a **separate repo** before broad code changes.
- A public backup repository named `mep` was created earlier: <https://github.com/mueedmak/mep>. Its known snapshot commit is `d51474ae114be6d9851372284b42bd827dc78a06`. Later local work was not confirmed pushed. Do not assume that backup contains current changes; do not push without a direct request.
- The user previously said “do not use MCPs” for the project bug review. Continue using local shell/files and ordinary web sources, not MCP tools.
- User previously asked to remove the login page/auth for the demo. Authentication is disabled in the demo configuration/working tree; do not re-enable casually.
- Projection button was removed; monitoring banner at top was removed. Dashboard styling changes happened earlier. The user said stop further prettification and focus on code/features.
- User explicitly cancelled a proposed manual asset on/off control. The existing timed availability demo is automatic for Booster_Pump_PLC; do not add manual controls unless requested again.
- No shutdown request is active in this turn. Prior laptop shutdown requests were for an earlier unattended run; do not shut down now.

## 3. Current rule-writing work (latest task)

The latest user request was “now lets write rules,” following a discussion of Suricata rules for the water-treatment scenario and which standards support them.

### Local edits made in this turn

- `docker/engine/ot-rules.rules`: changed the comment revision to 3 and replaced one broad Modbus `access write` rule with four rules matching Modbus function codes:
  - 5: write single coil (`SID 9000201`, revision 3)
  - 6: write single holding register (`SID 9000202`)
  - 15: write multiple coils (`SID 9000203`)
  - 16: write multiple holding registers (`SID 9000204`)
- Existing service-visibility and experimental rate rules remain. Rate values (TCP 30 SYN packets/source/endpoint/5 seconds; BACnet-port UDP 40 datagrams/source/5 seconds) are **project-set provisional thresholds**, not values from NIST, IEC, or Suricata.
- `Testing/ids_offline_rule_probe.py`: updated the offline packet probe to check that a function-6 write matches its write signature and a function-3 read does not match the function-5 write signature. It now exits nonzero if these checks fail.
- `docker/engine/Dockerfile`: copies that probe into the engine image at `/opt/caveot-tests/ids_offline_rule_probe.py`.
- `.dockerignore`: re-includes only the IDS probe file; the first image build failed because `Testing/` is excluded by default.
- Added `Reports/SURICATA_WATER_TREATMENT_RULES.md` with rationale, rule groups, limitations, test instructions, and sources.
- Static checks were run: Python syntax for the probe parsed; all 27 rule SIDs were unique; function codes 5/6/15/16 were present.
- After the user's “run the project” request, Docker was started through the selected WSL backend. The image built, and Suricata **7.0.3** accepted the configured rules using `suricata -T` during the image build. It emitted warnings that SYN-only rules are disabled in the to-client direction; the signatures are directional.
- The offline packet probe passed in the running engine container: function 6 produced SID 9000202, function 3 did not trigger a write signature, and Suricata exited 0. This validates only those fixtures; functions 5/15/16 remain untested.
- `docker compose ps` showed both `caveot-engine` and `caveot-honeypot` up. `http://127.0.0.1:5000/` returned HTTP 200; this turn did not inspect the full UI.

### Remaining validation gap

The revised rule file now passes Suricata 7.0.3 config validation in the engine build, and the basic offline probe passes. However, the probe covers only function 3 (read) and function 6 (single holding-register write). Do not claim the function 5, 15, or 16 rules are packet-validated yet.

The project is running. Re-run checks with:

```powershell
python docker_backend.py compose build engine
python docker_backend.py compose up -d
python docker_backend.py compose exec -T engine suricata -T -c /etc/suricata/suricata.yaml -S /var/lib/suricata/rules/ot-rules.rules
python docker_backend.py compose exec -T engine python3 /opt/caveot-tests/ids_offline_rule_probe.py
```

Before claiming all four rules work, extend fixtures with positive writes for 5, 15, and 16 and negative reads. Also validate normal simulated traffic and threshold alerts separately. Thresholds require a normal-traffic baseline and controlled positive/negative tests before being called tuned.

### Rule/standards defense

- The rules are custom CAVE-OT rules, not Suricata ET Open rules, official ISA/IEC rules, or a NIST ruleset.
- NIST SP 800-82 Rev. 3 §6.3.2.1 supports OT network monitoring, communication baselining, alert tuning, and testing; it does **not** prescribe this project's exact ports, rates, priorities, or numeric thresholds.
- IEC 62443-3-3 SR 6.2 is a continuous-monitoring security requirement, not a public signature library and not evidence of CAVE-OT compliance. The normative standard is paywalled; use the catalog and the public ISA mapping for careful attribution, not unverified quotations.
- Suricata 7.0.3 documentation supports the Modbus function keyword and threshold semantics. Rule `priority` is alert urgency; 1 is highest. It is neither an attack probability nor the CAVE-OT asset/CVE risk score.
- MITRE ATT&CK for ICS T0836 (Modify Parameter) helps contextualize control-parameter writes. It does not prove a write is malicious.
- Shared localhost source addresses cannot establish which workstation/operator sent a write. No real process values establish chlorine, pressure, tank-level, or pump consequences.

Sources:

- [NIST SP 800-82 Rev. 3, §6.3.2.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-82r3.pdf#page=146)
- [IEC 62443-3-3 catalog](https://webstore.iec.ch/en/publication/7033)
- [ISA public mapping of SR 6.2](https://www.isa.org/documents/d/isa-public/white-paper-iot-security-maturity-model-62443-mappings-for-asset-owners)
- [Suricata 7.0.3 Modbus keywords](https://docs.suricata.io/en/suricata-7.0.3/rules/modbus-keyword.html)
- [Suricata 7.0.3 thresholding](https://docs.suricata.io/en/suricata-7.0.3/rules/thresholding.html)
- [Suricata 7.0.3 rule metadata/priority](https://docs.suricata.io/en/suricata-7.0.3/rules/meta.html#priority)
- [MITRE ATT&CK for ICS T0836](https://attack.mitre.org/techniques/T0836/)

## 4. Previously completed work recorded in the project

The checkout contains a large number of local changes from prior work. The Git working tree is heavily modified/untracked; preserve it. Do not run a broad `git reset`, `git checkout .`, cleanup, or force-push.

- Report review: `Reports/report-review-2026-12-06/REVIEW.md`; source ZIP extracted under that folder. The report needed formula details, measured results, SRS deviations, diagram updates, and source/citation cleanup. PDF layout compilation was not completed because the required Tectonic bundle was unavailable.
- Updated presentation: `Reports/presentation-update-2026-12-08/output/CAVE-OT FYP-2 Final Presentation v4.pptx`; 13 slides (8 main + 5 backup), with speaker notes, actual results/limitations, and sources. Do not assume it includes the new rules from this turn.
- UI/demo edits: projection control removed; monitoring status banner removed; login/auth disabled per user; CVE applicability labels/column removed from the dashboard while backend evidence/applicability safeguards were retained.
- Remediation UI recovery fixes and browser evidence are documented in `Reports/BUG_AUDIT_2026-12-09.md` and `Testing/reports/bug-audit-browser-*.json`.
- Timed Booster_Pump_PLC availability demo is documented in `Reports/ASSET_AVAILABILITY_DEMO.md`; the JSON setting is `docker/shared/availability-demo.json`. It simulates withholding generated traffic at scan boundaries. It does not physically stop the listener or manually modify DB state. Do not add a UI toggle without renewed instruction.
- CVE refresh task was installed as weekly Sundays at 04:00 Pakistan time, named `CAVE-OT CVE Data Refresh`. Latest successful historical run recorded in `Reports/CVE_UPDATE_AND_DATABASE_CHECKS_2026-12-09.md`. NVD historical catch-up was **not complete** at that point; recent and historical cursors are separate. Do not claim full database freshness.
- A full suite was recorded as 245 passed in `Testing/reports/scheduler-database-2026-12-09.xml` before the current Suricata rule changes. That result does not validate this turn's new rules.
- Database/data-flow verification, encrypted backup restore, CVE updater safeguards, and report links are described in the CVE update report.

## 5. Data and system facts recorded earlier

These are dated observations, not guaranteed current runtime state:

- Database observation: 195 asset/CVE associations and 174 distinct CVE IDs; 0 confirmed applicability, 195 potential/unverified associations at the time. A currently observed scan snapshot had fewer associations while an inactive asset's historical findings remained in the DB. Do not equate association count with unique CVEs or all current asset findings.
- The six additional Cisco ASA matches discussed were old CVEs resurfaced through matching/update behavior, not six newly disclosed vulnerabilities. Engineering_WS identity/version was unverified.
- CVE model artifacts are local TF-IDF resources. The project is **not training an LLM**; the updater cleans/trains the local CVE text retrieval/vectorization artifacts. AI remediation uses a configured external provider when enabled. Model retrieval confidence is not proof of applicability or recommendation quality.
- The dashboard at `http://127.0.0.1:5000/` returned HTTP 200 on 9 Dec 2026 after startup. It was not fully browser-inspected in that turn.
- Docker backend selection is `docker/backend.json`: WSL distro `Ubuntu`. Always use `python docker_backend.py compose ...` to route through the selected backend instead of raw Docker commands.
- Previous storage measurement reported updater artifacts around 918 MB (stage/previous/cache/log breakdown is in the CVE report). It is a dated measurement; do not delete cache/backups without checking exact paths and retention need.

## 6. Risk scoring and evidence review context

The most important defense correction from prior project conversations:

- CVSS Environmental score is a standard CVSS output calculated from a full vector using FIRST's specification and configured Environmental metrics.
- EPSS and CISA KEV are external evidence signals with their own published meanings.
- Asset criticality and current IDS/anomaly effects are contextual/project-defined inputs.
- CAVE-OT's combined operational priority formula, weights, caps, event window, and thresholds are **not prescribed by NIST/IEC/FIRST**. They are project heuristics and must be documented as such in `Reports/FORMULAS.md`, with independent worked examples and sensitivity limitations.
- Keep uncertain applicability/identity separate from severity and priority. A high score does not mean confirmed vulnerable.
- Suricata event priority is distinct from risk formula prioritization. Current IDS-derived adjustments are small/limited and project policy values are in `risk_policy.py`/`Reports/FORMULAS.md`.
- Evidence review should preserve provenance (source, timestamp, reviewer, observed/verified values) and should not let a later automated scan silently overwrite analyst verification.
- Historical old reports may describe a retired formula or retired status handling. Check `Reports/FORMULAS.md`, `Reports/FORMULA_SOURCE_AUDIT_2026-12-04.md`, and current code before quoting historical docs.

## 7. Project folders worth reading first

- `README.md` — current setup and overview.
- `Reports/IMPLEMENTATION_STATUS.md` — resumed implementation status, verify its timestamp.
- `Reports/REMAINING_WORK_PLAN.md` — major unresolved completion/evaluation work.
- `Reports/FORMULAS.md` and `Reports/FORMULA_SOURCE_AUDIT_2026-12-04.md` — formula semantics/source audit.
- `Reports/POLICY_REVIEW_EXPLAINED.md` — policy and analyst workflow explanation.
- `Reports/ASSET_AVAILABILITY_DEMO.md` — timed asset demo.
- `Reports/CVE_UPDATE_AND_DATABASE_CHECKS_2026-12-09.md` — updater, weekly schedule, DB verification, counts and limits.
- `Reports/BUG_AUDIT_2026-12-09.md` — recent bug fixes and UI evidence.
- `Reports/SURICATA_WATER_TREATMENT_RULES.md` — latest rule rationale and immediate validation gap.
- `Reports/DEMO_GUIDE.md` — operator/demo instructions.
- `Testing/reports/` — timestamped test evidence; read the exact file named by each report rather than extrapolating.

## 8. Recommended immediate next steps

1. The project is running now. Re-check state before later work; do not silently switch backends if WSL stops.
2. Expand the packet probe to cover Modbus functions 5, 6, 15, and 16 with a matching expected SID/message per fixture, plus read-only negative cases. Check false positives and ensure all four write operations are parsed on the configured custom ports.
3. Decide whether to retain SYN/UDP thresholds after a documented normal-traffic baseline and controlled positive/negative cases. Until then call them experimental observation thresholds.
4. Do not claim IEC compliance, attack detection accuracy, physical process impact, operator attribution, confirmed CVE applicability, or full NVD catch-up without fresh supporting evidence.
5. Reconcile handoff/report/presentation claims with current code and fresh results. No commits, pushes, or publication unless the user asks.

## 9. Working safely in this checkout

- The selected writable workspace is `A:\LATEST_FYP_MIDEVAL\FYP`.
- Git has many modified/untracked files from authorized prior tasks; inspect `git status` before and after narrow work and touch only necessary files.
- Do not expose `.env`, API keys, database credentials, local model caches, or personal data in reports or command output.
- Avoid expensive full suites or image rebuilds when they are not necessary; the C: drive was previously low on free space. Check current free space before large installs/builds.
- When reporting results, distinguish **implemented**, **static-checked**, **unit-tested**, **container-validated**, and **live-observed** states.
