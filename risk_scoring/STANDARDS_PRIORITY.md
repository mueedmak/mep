# Standards-only priority method (experimental)

Code: `risk_scoring/standards_priority.py`, `risk_scoring/ssvc.py`.
Device ratings: `risk_scoring/standards_profile.json`.
Tests: `tests/test_standards_priority.py`.

This method runs **next to** the live formula in `contextual_risk.py`. `/api/vulnerabilities` adds a `standards` result to every finding (`order=standards` sorts by it), and the Vulnerabilities page has a RANKING toggle (Current formula / Standards), decision filters, and a CISA Decision column with a "Why" panel. The old score is still computed, stored and shown unchanged. It adds no project weights or coefficients: every input comes from a published standard, and findings are **ordered**, not summed.

## The method

For each (device, CVE) finding, compute a sort key and order findings by it. A position higher in the key always outranks anything lower in the key:

| # | Key | Standard |
|---|-----|----------|
| 1 | **SSVC decision**: Act > Attend > Track* > Track | CISA SSVC Guide (Nov 2022), Table 9 |
| 2 | **Incident indicator present** on the device | NIST SP 800-61r2 §3.2.2 |
| 3 | **CVSS v3.1 Environmental score**, using the device's FIPS 199 ratings | FIRST CVSS v3.1 §7.3, Table 12; NIST FIPS 199 |
| 4 | **EPSS probability** | FIRST EPSS; CERT/CC SSVC "EPSS percentiles" page (raw EPSS as a secondary key inside an SSVC outcome) |
| 5 | CVE id, then device | Only makes the order total and repeatable |

Each SSVC decision carries CISA's own remediation timing (Table 1). For example, Act means "as soon as possible".

### 1. SSVC decision points: where each comes from

| Decision point | CAVE-OT evidence | Rule and source |
|---|---|---|
| **Exploitation** (None / Public PoC / Active) | CISA KEV, CVSS `E`, EPSS | In KEV → **Active** (CISA Table 2: credible public evidence of exploitation in the wild; CERT/CC example table DT_EXP rule 1). Otherwise: CVSS Exploit Code Maturity if the vector defines it (`U` → None; `P`/`F`/`H` → Public PoC); else **NVD reference tags**: an `Exploit`-tagged reference → Public PoC (CISA Table 2 names NVD "and links therein" as a source), analysed references with no `Exploit` tag → None; else no evidence → `E` Not Defined treated as `H` (CVSS v3.1 Table 9), so Public PoC. Then the CERT/CC DT_EXP EPSS rules: ≥ 0.90 → Active; 0.75–0.90 → one step up; 0.55–0.75 and PoC → Active |
| **Automatable** (No / Yes) | CVSS AV, AC, PR, UI | Yes only when AV:N, AC:L, PR:N, UI:N. Any one barrier makes it No: authentication, not network-reachable, human interaction, or high complexity (CISA Table 4 and p.5: "one effective barrier is enough"). With no vector, assume Yes (CERT/CC: "the safer answer to assume is yes") |
| **Technical Impact** (Partial / Total) | CVSS C, I | Total when C:H or I:H. CISA Table 3 defines Total as total control *or* total disclosure, and CVSS defines C:H / I:H as *total* loss. Availability-only impact is Partial: CISA Table 3 says "a denial-of-service attack is a form of limited control" |
| **Mission & Well-Being** (Low / Medium / High) | Device profile | Mission Prevalence (CISA Table 5) × Public Well-Being Impact (CISA Table 6), combined by CISA Table 8 |

When evidence is missing, the method takes the worse value and records that it did. The CISA guide allows no "unknown" value and tells analysts to use "the most reasonable assumption".

### 2. Incident indicators

NIST SP 800-61r2 §3.2.2 defines an indicator as "a sign that an incident may have occurred or may be occurring now". It lists both signals CAVE-OT produces:
- a network IDS alert;
- "an unusual deviation from typical network traffic flows".

So a finding gets an indicator when its device has either:
- a priority-1 or priority-2 Suricata alert in the current window. Priority-3 "service visibility" rules are inventory observations, not attack signatures;
- or a **confirmed** anomaly, meaning one flagged on 2 consecutive cycles.

Rev. 3 (April 2025) supersedes Rev. 2 and restructures the guide around CSF 2.0; the definitions are quoted from Rev. 2.

An indicator is **not** treated as SSVC "Active" exploitation. Our IDS rules are not CVE-specific, so an alert does not prove that *this* CVE was exploited. The indicator therefore reorders findings only within the same SSVC decision. It flags the device for incident handling and never lifts a finding over a higher decision.

### 3. Severity: CVSS v3.1 Environmental with FIPS 199

Each device has a FIPS 199 security category, SC = {(C, level), (I, level), (A, level)}. Each level maps to a CVSS Security Requirement:

| FIPS 199 | CVSS CR / IR / AR | Why they match |
|---|---|---|
| LOW: "limited adverse effect" | L (×0.5) | CVSS Table 12, Low: "only a limited adverse effect" |
| MODERATE: "serious adverse effect" | M (×1.0) | CVSS Table 12, Medium: "a serious adverse effect" |
| HIGH: "severe or catastrophic adverse effect" | H (×1.5) | CVSS Table 12, High: "a catastrophic adverse effect" |

The CVSS standard defines its Security Requirements in FIPS 199's own words, so the mapping is one-to-one. The SCADA server uses the exact categorization from the worked example in NIST SP 800-82r3 §4.3.2: {(C, LOW), (I, HIGH), (A, HIGH)}.

- **v3.0 vectors:** the reported NVD score is kept, because the Environmental equations are v3.1-only. The vector's metrics still feed the SSVC decision points; the two versions share the same metric grammar.
- **No v3 vector:** the reported score is kept, and SSVC uses the worse-value assumptions.

## What replaced the old project weights

| Old formula (`contextual_risk.py`) | Standards method |
|---|---|
| `criticality` 0–1, set by us, and the 0.5 floor | FIPS 199 C/I/A, Mission Prevalence and Public Well-Being, each with a written reason (`standards_profile.json`) |
| `0.75 × EPSS + 0.75 × KEV` | SSVC Exploitation (KEV, CVSS E, EPSS rules from CERT/CC) |
| `1.5 × min(alerts/30, 1)` and `1.0 × anomaly` | SP 800-61 incident indicator, used as an ordering key |
| Weighted sum, capped at 10 | Lexicographic order: no weights, no cap |

FIRST's EPSS FAQ says multiplying EPSS by CVSS "is never a good idea". The old formula *added* weighted EPSS rather than multiplying it, but the new method avoids combining them arithmetically at all.

## Verification (`tests/test_standards_priority.py`, 43 tests)

- **Conformance**
  - All 36 rows of CISA Table 9, compared against a separate copy kept in the test file.
  - All 9 cells of Table 8.
  - The CISA timelines.
- **Derivations**
  - Every Automatable barrier.
  - Technical Impact, including DoS-only → Partial.
  - Exploitation: KEV, every EPSS band, and the `E:X` default.
- **Mathematical properties**
  - The official SSVC table is monotone: raising any decision point never lowers the decision. All 36 rows × 4 axes are checked.
  - Exploitation is monotone in EPSS.
  - The Environmental score is monotone in every FIPS 199 level (400 random vectors).
  - The ordering is a strict total order: no ties, transitive, and independent of input order (300 random findings).
- **Hand calculation:** CVE-2019-6813 on the Dosing Pump with AR:H gives 9.3; with all-LOW ratings it gives 5.7.
- **Profiles:** every configured asset has a profile with a reason. FIPS 199 "NOT APPLICABLE" is rejected at system level, as FIPS 199 requires.
- **Full suite:** 308 passed (the 265 existing tests plus the 43 new ones).

## Results on the live database (10 Dec 2026, 171 findings excluding NOT_AFFECTED)

| Decision | All findings | CONFIRMED only |
|---|---|---|
| Act | 3 | 0 |
| Attend | 28 | 5 |
| Track* | 41 | 7 |
| Track | 99 | 4 |

- **Act (3):** Engineering WS (Cisco ASA) CVE-2018-0101, CVE-2016-1287 and CVE-2020-3452. Each is KEV + Automatable + Total. All three are POTENTIAL, so they need evidence review before remediation.
- **Top confirmed findings:** 5 SCADA server CVEs reach **Attend**, because the SCADA server is Essential, so Mission & Well-Being is High.
- **Turbidity PLC CVE-2018-7790 and 7791** (CVSS 9.8, unauthenticated) were CRITICAL under the old formula and are now **Track\***. SSVC sees no active exploitation, and the turbidity PLC is rated Support/Material (Medium). This is the biggest change in behaviour. If the engineers rate turbidity monitoring Essential, both become **Attend**.
- **POTENTIAL CVEs on the Dosing, UV and Filtration PLCs** (DoS bugs) rise to **Attend** with severity 9.3, because of AR:HIGH and Mission & Well-Being High.

## Known limitations

1. **The device ratings are a draft.** FIPS 199 assigns categorization to the organization. The standard supplies the scale and definitions; the plant's engineers must confirm the values.
2. **Exploit evidence is only as good as NVD's reference tags.** 151 of 174 stored NVD records carry tags (7 have an `Exploit` reference). The other 23 have untagged references, so Public PoC is assumed for them. A missing `Exploit` tag means NVD lists no exploit reference; it does not prove that none exists. Checking ExploitDB or Metasploit directly would strengthen this.
3. **The EPSS → Exploitation rules come from a CERT/CC *example* table** (`example:DT_EXP:1.0.0`, marked not registered). It is official CERT/CC documentation, but not a mandated rule.
4. **The CVSS → Automatable and Technical Impact rules are derivations.** They follow the CISA guide's own definitions; CERT/CC publishes no official vector mapping. Each rule's basis is stored with every result so an analyst can override it.
5. **The SSVC "Support" definition is written for CISA's view across many entities** ("supports MEFs for two or more entities"). It is applied here to a single utility as "supports, but does not itself perform, the mission essential function".
