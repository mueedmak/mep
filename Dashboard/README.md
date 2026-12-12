# Web dashboard

Flask web app: page routes and APIs (`*_api.py`), templates in `templates/`, page scripts in `static/pages/`. Run with `python Dashboard/app.py`.

| File | What it does |
|---|---|
| `app.py` | Starts the web dashboard: page routes, main data APIs, charts and the Start/Stop Passive Scan control. |
| `background_services.py` | Supervise ingestion and create encrypted backups at ten-minute intervals. |
| `evidence_api.py` | Review inventory attestations and refresh authoritative applicability data. |
| `ids_rules.py` | Read-only explanations of the Suricata rules behind dashboard alerts. |
| `manage_users.py` | Create local users interactively; secrets are never command-line arguments. |
| `monitoring_view.py` | Read-only monitoring presentation; saved observations are not current status. |
| `policy_api.py` | Policy Compliance API Extension for CAVE-OT Dashboard |
| `process_lock.py` | Hold an OS lock for the lifetime of the dashboard process. |
| `remediation_api.py` | Remediation Advisor API Extension for CAVE-OT Dashboard |
| `security.py` | Local accounts, TOTP, role checks, CSRF and a tamper-evident action ledger. |

See [PROJECT_STRUCTURE.md](../PROJECT_STRUCTURE.md) for how this folder fits into the whole system.
