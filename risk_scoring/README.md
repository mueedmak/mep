# Risk scoring

Calculates the standard CVSS 3.1 score and the OT contextual risk score and tier for every finding. Pages: Vulnerabilities, Home charts.

| File | What it does |
|---|---|
| `contextual_risk.py` | FIRST CVSS severity plus explicitly custom operational prioritization. |
| `cvss31.py` | FIRST CVSS v3.1 equations, sections 6-7 and Appendix A. |
| `risk_policy.py` | Project parameters, not numerical NIST/NERC requirements. |

See [PROJECT_STRUCTURE.md](../PROJECT_STRUCTURE.md) for how this folder fits into the whole system.
