# Remediation advisor

AI-drafted remediation advice grounded in NVD records and OT standards, checked by the policy gatekeeper before an analyst decides. Page: Remediation.

| File | What it does |
|---|---|
| `refresh_sources.py` | Refresh selected authoritative CVE records without replacing legacy models. |
| `remediation_advisor.py` | CAVE-OT Remediation Advisor — Groq Edition |
| `retrieval.py` | Retrieve CVE-specific records and analyst-preserved advisory passages. |
| `source_records.py` | On-demand authoritative NVD retrieval. No arbitrary URL fetching. |
| `source_refresh.py` | Keep NVD source records current without analyst clicks. |
| `verify_provider.py` | Verify Groq connectivity without printing or storing credentials. |

See [PROJECT_STRUCTURE.md](../PROJECT_STRUCTURE.md) for how this folder fits into the whole system.
