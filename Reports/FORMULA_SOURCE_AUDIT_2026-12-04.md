# Formula source audit — 4 December 2026

## Previous files located

- `Reports/FORMULAS.md`: the existing formula and primary-source bibliography.
- `output/documents/CAVE_OT_Risk_Scoring_Defense.docx`: the seven-page defense
  guide, with footnotes, worked example and examiner questions.
- `Reports/RISK_STANDARDS_CONFORMANCE.json`: saved comparison with FIRST's
  calculator: 16,776 comparisons and zero mismatches. This is historical local
  calculator evidence, not independent certification of the combined formula.
- `cvss31.py`: the standard calculator implementation.
- `contextual_risk.py` and `risk_policy.py`: the custom combination and coefficients.

The first two documents already acknowledge the numerical sourcing problem.
Neither establishes an international standard for the final combined equation.

## Claim-to-source mapping

| Formula element | Exact source and locator | What can be claimed |
| --- | --- | --- |
| CVSS Base/Temporal/Environmental equations | [FIRST CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document), sections 7.1–7.4, Appendix A | Published equations, constants and rounding rules; use the complete applicable vector. |
| CIA N=0, L=0.22, H=0.56; CR/IR/AR X/M=1, L=0.5, H=1.5 | Same specification, table 16 | Standard metric values inside their defined equations. They do not justify a separate custom bonus with an identical number. |
| Severity bands | Same specification, section 5, table 14 | Standard CVSS severity bands, including zero=None. Applying them to a custom score is a project choice. |
| Severity versus risk | [FIRST v3.1 User Guide](https://www.first.org/cvss/v3.1/user-guide#2-1-CVSS-Measures-Severity-not-Risk), section 2.1 | CVSS severity is an input to broader risk assessment, not a complete risk measure. |
| EPSS meaning | [FIRST EPSS](https://www.first.org/epss/), introduction | A CVE-level forecast of exploitation in the wild over the next 30 days. Does not prescribe multiplying EPSS by 0.75. |
| KEV meaning | [Official CISA KEV bulletin](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/4318a48), 3 November 2026, exploitation evidence and prioritization discussion | Exploitation evidence informs prioritization. The bulletin does not establish a 0.75-point KEV bonus. |
| OT operational consequences | [NIST SP 800-82r3](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-82r3.pdf), sections 4.1.1–4.1.2, printed pages 46–53 | Assess plant-specific safety, availability and consequences. This does not supply the project coefficient table. |
| International OT risk framework | [IEC 62443-3-2:2020 official scope](https://webstore.iec.ch/en/publication/30727) | Zone/conduit risk assessment and target security levels. Only public scope inspected; paid clauses have not been audited. |
| International risk-management guidance | [ISO/IEC 27005:2022 official overview](https://www.iso.org/standard/80585.html) | Contextual risk assessment and treatment. Public overview is not evidence for exact numerical coefficients or clause-level compliance. |
| International CVSS adoption | [ITU-T X.1521, March 2016](https://www.itu.int/rec/T-REC-X.1521-201603-I/en) | That recommendation covers CVSS 3.0. Do not mislabel the project's v3.1 implementation as that exact edition. |

## Unsupported arithmetic in the current combined formula

The following are explicitly project-defined in `risk_policy.py`, not justified
by the verified sources above:

- The `0.5 + 0.5 × criticality` multiplier.
- EPSS multiplied by 0.75; KEV adding 0.75.
- IDS maximum 1.5 points; saturation at 30 weighted events; severity weights
  1, 0.6 and 0; the 300-second observation window.
- Anomaly multiplied by 1 and added to severity.
- Addition of all terms, capping at 10, and the per-device criticality decimals.

The retired CIA 20/30/50 weighting likewise has no established normative source
in this audit. Shared numerical values do not imply shared provenance: FIRST's
1.5 security-requirement constant does not validate a 1.5-point IDS contribution.
EPSS/KEV and IDS/anomaly may overlap; no independence assumption was validated.

## Required resolution before claiming a fully sourced formula

Recommended design: use the published CVSS Environmental score as the numerical
severity when a valid complete supported vector is available; otherwise retain
the source's reported severity with its version and limitations. Keep EPSS,
KEV, applicability and local observations as separate evidenced decision inputs.
Do not invent conversions into CVSS metrics or a replacement weighted sum.

If action prioritization requires combining context, evaluate a published
stakeholder decision framework, such as [CISA/SEI SSVC](https://certcc.github.io/SSVC/howto/).
Select its stakeholder model and document each required input; missing safety,
mission or exploitation evidence must remain unknown. CISA SSVC is guidance,
not an international numeric scoring standard, and adopting a complete tree is
an implementation change requiring validation.

Alternatively, retain the current expression as a research heuristic only and
perform independently labeled calibration, sensitivity and ablation studies.
That route cannot meet a requirement that every coefficient be prescribed by
an external standard. The current formula has not been changed by this audit.

Defensible present answer: “Our CVSS calculator follows FIRST's published
equations. The additional weighted priority is project-defined and has not been
validated as a standardized risk formula. We must separate or replace it before
claiming a fully sourced model.”

## Dashboard readability rationale

The separate readability update targets [WCAG 2.2 SC 1.4.3](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html)
(text contrast) and [SC 1.4.4](https://www.w3.org/WAI/WCAG22/Understanding/resize-text.html)
(text enlargement). Larger system fonts, brighter secondary text, reduced visual
decoration and a saved projection setting address the reported presentation issue.
The exact font sizes are implementation choices, not values mandated by WCAG.
Targeting these criteria is not a claim that the whole application conforms.
