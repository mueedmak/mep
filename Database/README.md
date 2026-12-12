# Database

PostgreSQL tables and the code that copies each monitoring cycle into the database.

| File | What it does |
|---|---|
| `backup_service.py` | Encrypted PostgreSQL backups and restore checks in disposable databases. |
| `create_db.py` | Create the configured PostgreSQL database for a fresh local installation. |
| `db_ingestor.py` | Loads a model_input.json file of devices and CVEs into the database (manual import). |
| `db_manager.py` | Database helper functions used by the query tool: summaries, device lists, critical findings. |
| `db_policy_setup.py` | Creates the policy compliance tables. |
| `db_query.py` | Command-line tool to print devices, critical findings and alerts from the database. |
| `db_remediation_setup.py` | Creates the remediation advisor tables. |
| `db_setup.py` | Initialize the inventory, vulnerability and alert schema. |
| `evidence_store.py` | Analyst attestations and source records survive scans without hiding changes. |
| `file_watcher.py` | Watch the atomic snapshot manifest; retry pending changes after debounce. |
| `graph_projection.py` | Recompute configured path costs after host-side applicability enrichment. |
| `migrate_audit_fixes.py` | Idempotent repair with preserved before-images; one transaction per version. |
| `migrate_policy_reviews.py` | Idempotent analyst-review ledger setup; preserve all existing decisions. |
| `request_connection.py` | Ensure connections close even when handlers return early or raise. |
| `runtime_constraints.py` | Additional non-destructive constraints and remediation audit columns. |
| `sync_db.py` | Copies each complete monitoring cycle (devices, CVEs, risk, alerts, attack paths) into PostgreSQL. |
| `verify_tables.py` | Inspect database tables without changing plant evidence. |
| `db_schema.sql` | Core tables: assets, vulnerabilities, alerts. |
| `db_schema_policy.sql` | Policy compliance tables: rules, results, analyst reviews. |
| `db_schema_remediation.sql` | Remediation advisor tables: recommendations, decisions, evidence sources. |

See [PROJECT_STRUCTURE.md](../PROJECT_STRUCTURE.md) for how this folder fits into the whole system.
