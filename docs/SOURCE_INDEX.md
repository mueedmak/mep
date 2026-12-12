# Source index

Regenerate with `python tools/build_source_index.py`.
Historical scripts and offline experiments are not current runtime entry points.
See `CODE_QUALITY.md` for contracts and the recommended code walkthrough.

| Source | Role | Responsibility |
| --- | --- | --- |
| [.github/workflows/quality.yml](../.github/workflows/quality.yml) | Runtime / supporting configuration | Supporting presentation, verification or platform configuration. |
| [.playwright-mcp/page-2026-12-09T08-42-22-375Z.yml](../.playwright-mcp/page-2026-12-09T08-42-22-375Z.yml) | Runtime / supporting configuration | Supporting presentation, verification or platform configuration. |
| [archive/check_database.py](../archive/check_database.py) | Historical VM reference | Check database state and verify CVE counts |
| [archive/check_database_fixed.py](../archive/check_database_fixed.py) | Historical VM reference | Check database state and verify CVE counts - Fixed version |
| [archive/check_db.py](../archive/check_db.py) | Historical VM reference | Inspect the configured PostgreSQL installation for local diagnostics. |
| [archive/convert_to_scan_results.py](../archive/convert_to_scan_results.py) | Historical VM reference | Convert saved model input into the historical scan-results format. |
| [archive/copy_model_files.bat](../archive/copy_model_files.bat) | Historical VM reference | Supporting presentation, verification or platform configuration. |
| [archive/create_model_input.py](../archive/create_model_input.py) | Historical VM reference | Build offline model inputs from saved asset observations. |
| [archive/CVE_Pipeline/cve_mapper.py](../archive/CVE_Pipeline/cve_mapper.py) | Historical VM reference | CAVE-OT CVE Mapper |
| [archive/CVE_Pipeline/discover.py](../archive/CVE_Pipeline/discover.py) | Historical VM reference | CAVE-OT Discovery Script |
| [archive/CVE_Pipeline/query_all_cves.py](../archive/CVE_Pipeline/query_all_cves.py) | Historical VM reference | Query the model and show ALL matching CVEs |
| [archive/CVE_Pipeline/query_multiple_assets.py](../archive/CVE_Pipeline/query_multiple_assets.py) | Historical VM reference | Query the model for MULTIPLE assets/PLCs |
| [archive/CVE_Pipeline/risk_scorer.py](../archive/CVE_Pipeline/risk_scorer.py) | Historical VM reference | CAVE-OT Risk Scorer |
| [archive/CVE_Pipeline/risk_scorer_v2.py](../archive/CVE_Pipeline/risk_scorer_v2.py) | Historical VM reference | CAVE-OT Risk Scorer v2 |
| [archive/dashboard_unused/pipeline.html](../archive/dashboard_unused/pipeline.html) | Historical VM reference | Supporting presentation, verification or platform configuration. |
| [archive/dashboard_unused/pipeline.js](../archive/dashboard_unused/pipeline.js) | Historical VM reference | Supporting presentation, verification or platform configuration. |
| [archive/find_model_files.bat](../archive/find_model_files.bat) | Historical VM reference | Supporting presentation, verification or platform configuration. |
| [archive/old_assets_scripts/check_output.py](../archive/old_assets_scripts/check_output.py) | Historical VM reference | Inspect generated asset-discovery output for local troubleshooting. |
| [archive/patch_css.py](../archive/patch_css.py) | Historical VM reference | Historical CSS patch helper; not part of dashboard startup. |
| [archive/Policy_Compliance_old/policy_model_trainer_improved.py](../archive/Policy_Compliance_old/policy_model_trainer_improved.py) | Historical VM reference | Improved Policy Compliance Model Trainer |
| [archive/Policy_Compliance_old/policy_predictor_updated.py](../archive/Policy_Compliance_old/policy_predictor_updated.py) | Historical VM reference | Updated Policy Compliance Predictor with better explanations |
| [archive/run_pipeline.bat](../archive/run_pipeline.bat) | Historical VM reference | Supporting presentation, verification or platform configuration. |
| [archive/test_api.py](../archive/test_api.py) | Historical VM reference | Manual local dashboard API smoke checks; not an independent accuracy study. |
| [archive/test_dashboard.html](../archive/test_dashboard.html) | Historical VM reference | Supporting presentation, verification or platform configuration. |
| [archive/test_policy.py](../archive/test_policy.py) | Historical VM reference | Read-only deterministic check of stored runtime assets. |
| [archive/verify_nfrs.py](../archive/verify_nfrs.py) | Historical VM reference | Verification entry point: executed regression tests, not keyword assertions. |
| [archive/verify_project.py](../archive/verify_project.py) | Historical VM reference | Run local setup diagnostics; these checks do not establish field accuracy. |
| [archive/vm_extra/dataset_fixer.py](../archive/vm_extra/dataset_fixer.py) | Historical VM reference | CAVE-OT Policy Gatekeeper Dataset Generator v2 |
| [archive/vm_shared_folder/alert_ingester.py](../archive/vm_shared_folder/alert_ingester.py) | Historical VM reference | Legacy VM alert ingester helper retained for reference. |
| [archive/vm_shared_folder/backup_hmi_traffic.py](../archive/vm_shared_folder/backup_hmi_traffic.py) | Historical VM reference | Legacy VM backup hmi traffic helper retained for reference. |
| [archive/vm_shared_folder/bacnet_traffic.py](../archive/vm_shared_folder/bacnet_traffic.py) | Historical VM reference | Legacy VM bacnet traffic helper retained for reference. |
| [archive/vm_shared_folder/booster_traffic.py](../archive/vm_shared_folder/booster_traffic.py) | Historical VM reference | Legacy VM booster traffic helper retained for reference. |
| [archive/vm_shared_folder/cave_monitor.py](../archive/vm_shared_folder/cave_monitor.py) | Historical VM reference | Legacy VM cave monitor helper retained for reference. |
| [archive/vm_shared_folder/coordinator.py](../archive/vm_shared_folder/coordinator.py) | Historical VM reference | Legacy VM coordinator helper retained for reference. |
| [archive/vm_shared_folder/cve_discovery.py](../archive/vm_shared_folder/cve_discovery.py) | Historical VM reference | CAVE-OT CVE Discovery Script |
| [archive/vm_shared_folder/discover.py](../archive/vm_shared_folder/discover.py) | Historical VM reference | CAVE-OT Discovery Script |
| [archive/vm_shared_folder/discover_old.py](../archive/vm_shared_folder/discover_old.py) | Historical VM reference | Legacy VM discover old helper retained for reference. |
| [archive/vm_shared_folder/dnp3_traffic.py](../archive/vm_shared_folder/dnp3_traffic.py) | Historical VM reference | Legacy VM dnp3 traffic helper retained for reference. |
| [archive/vm_shared_folder/final_tui.py](../archive/vm_shared_folder/final_tui.py) | Historical VM reference | Legacy VM final tui helper retained for reference. |
| [archive/vm_shared_folder/fix_tui_suricata.sh](../archive/vm_shared_folder/fix_tui_suricata.sh) | Historical VM reference | Supporting presentation, verification or platform configuration. |
| [archive/vm_shared_folder/flowmeter_traffic.py](../archive/vm_shared_folder/flowmeter_traffic.py) | Historical VM reference | Legacy VM flowmeter traffic helper retained for reference. |
| [archive/vm_shared_folder/hmi_traffic.py](../archive/vm_shared_folder/hmi_traffic.py) | Historical VM reference | Legacy VM hmi traffic helper retained for reference. |
| [archive/vm_shared_folder/live_comms.py](../archive/vm_shared_folder/live_comms.py) | Historical VM reference | Legacy VM live comms helper retained for reference. |
| [archive/vm_shared_folder/new_tui.py](../archive/vm_shared_folder/new_tui.py) | Historical VM reference | Legacy VM new tui helper retained for reference. |
| [archive/vm_shared_folder/newdiscover.py](../archive/vm_shared_folder/newdiscover.py) | Historical VM reference | Legacy VM newdiscover helper retained for reference. |
| [archive/vm_shared_folder/reservoir_traffic.py](../archive/vm_shared_folder/reservoir_traffic.py) | Historical VM reference | Legacy VM reservoir traffic helper retained for reference. |
| [archive/vm_shared_folder/risk_scorer_v2.py](../archive/vm_shared_folder/risk_scorer_v2.py) | Historical VM reference | CAVE-OT Risk Scorer v2 |
| [archive/vm_shared_folder/run_cave_ot.sh](../archive/vm_shared_folder/run_cave_ot.sh) | Historical VM reference | Supporting presentation, verification or platform configuration. |
| [archive/vm_shared_folder/run_cave_ot_tui.sh](../archive/vm_shared_folder/run_cave_ot_tui.sh) | Historical VM reference | Supporting presentation, verification or platform configuration. |
| [archive/vm_shared_folder/s7_traffic.py](../archive/vm_shared_folder/s7_traffic.py) | Historical VM reference | Legacy VM s7 traffic helper retained for reference. |
| [archive/vm_shared_folder/smart_discover.py](../archive/vm_shared_folder/smart_discover.py) | Historical VM reference | Legacy VM smart discover helper retained for reference. |
| [archive/vm_shared_folder/suricata.yaml](../archive/vm_shared_folder/suricata.yaml) | Historical VM reference | Supporting presentation, verification or platform configuration. |
| [archive/vm_shared_folder/traffic.py](../archive/vm_shared_folder/traffic.py) | Historical VM reference | Legacy VM traffic helper retained for reference. |
| [archive/vm_shared_folder/tui_pipeline.py](../archive/vm_shared_folder/tui_pipeline.py) | Historical VM reference | Legacy VM tui pipeline helper retained for reference. |
| [archive/vm_shared_folder/turbidity_traffic.py](../archive/vm_shared_folder/turbidity_traffic.py) | Historical VM reference | Legacy VM turbidity traffic helper retained for reference. |
| [archive/vm_shared_folder/uv_traffic.py](../archive/vm_shared_folder/uv_traffic.py) | Historical VM reference | Legacy VM uv traffic helper retained for reference. |
| [archive/vm_shared_folder/waterquality_traffic.py](../archive/vm_shared_folder/waterquality_traffic.py) | Historical VM reference | Legacy VM waterquality traffic helper retained for reference. |
| [archive/vm_shared_folder/write_rules.sh](../archive/vm_shared_folder/write_rules.sh) | Historical VM reference | Supporting presentation, verification or platform configuration. |
| [attack_paths/__init__.py](../attack_paths/__init__.py) | Monitoring engine feature (attack_paths) | Builds the plant network graph and finds the cheapest attack path from IT entry points to OT targets. |
| [attack_paths/attack_path.py](../attack_paths/attack_path.py) | Monitoring engine feature (attack_paths) | attack_path.py — Attack Path Analysis for CAVE-OT |
| [common/__init__.py](../common/__init__.py) | Shared helper | Shared helpers used by every feature: project paths and settings, input validation, safe JSON file writing. |
| [common/pipeline_paths.py](../common/pipeline_paths.py) | Shared helper | Shared path constants for the offline CVE-processing/training pipeline |
| [common/snapshot_io.py](../common/snapshot_io.py) | Shared helper | Publish complete immutable monitoring cycles; partial writes never ingest. |
| [common/validation.py](../common/validation.py) | Shared helper | Validation at pipeline and API boundaries. Missing evidence stays missing. |
| [Dashboard/app.py](../Dashboard/app.py) | Runtime / supporting configuration | CAVE-OT Dashboard — Flask Application |
| [Dashboard/background_services.py](../Dashboard/background_services.py) | Runtime / supporting configuration | Supervise ingestion and create encrypted backups at ten-minute intervals. |
| [Dashboard/evidence_api.py](../Dashboard/evidence_api.py) | Runtime / supporting configuration | Review inventory attestations and refresh authoritative applicability data. |
| [Dashboard/ids_rules.py](../Dashboard/ids_rules.py) | Runtime / supporting configuration | Read-only explanations of the Suricata rules behind dashboard alerts. |
| [Dashboard/manage_users.py](../Dashboard/manage_users.py) | Runtime / supporting configuration | Create local users interactively; secrets are never command-line arguments. |
| [Dashboard/monitoring_view.py](../Dashboard/monitoring_view.py) | Runtime / supporting configuration | Read-only monitoring presentation; saved observations are not current status. |
| [Dashboard/policy_api.py](../Dashboard/policy_api.py) | Runtime / supporting configuration | Policy Compliance API Extension for CAVE-OT Dashboard |
| [Dashboard/process_lock.py](../Dashboard/process_lock.py) | Runtime / supporting configuration | Hold an OS lock for the lifetime of the dashboard process. |
| [Dashboard/remediation_api.py](../Dashboard/remediation_api.py) | Runtime / supporting configuration | Remediation Advisor API Extension for CAVE-OT Dashboard |
| [Dashboard/security.py](../Dashboard/security.py) | Runtime / supporting configuration | Local accounts, TOTP, role checks, CSRF and a tamper-evident action ledger. |
| [Dashboard/static/base.css](../Dashboard/static/base.css) | Runtime / supporting configuration | Supporting presentation, verification or platform configuration. |
| [Dashboard/static/bootstrap-icons.css](../Dashboard/static/bootstrap-icons.css) | Runtime / supporting configuration | Vendor distribution; upstream formatting and license notices preserved. |
| [Dashboard/static/bootstrap.bundle.min.js](../Dashboard/static/bootstrap.bundle.min.js) | Runtime / supporting configuration | Vendor distribution; upstream formatting and license notices preserved. |
| [Dashboard/static/bootstrap.min.css](../Dashboard/static/bootstrap.min.css) | Runtime / supporting configuration | Vendor distribution; upstream formatting and license notices preserved. |
| [Dashboard/static/chart.min.js](../Dashboard/static/chart.min.js) | Runtime / supporting configuration | Vendor distribution; upstream formatting and license notices preserved. |
| [Dashboard/static/pages/alerts.js](../Dashboard/static/pages/alerts.js) | Runtime / supporting configuration | Alerts behavior; loaded after shared page helpers. |
| [Dashboard/static/pages/assets.js](../Dashboard/static/pages/assets.js) | Runtime / supporting configuration | Assets behavior; loaded after shared page helpers. |
| [Dashboard/static/pages/attack_paths.js](../Dashboard/static/pages/attack_paths.js) | Runtime / supporting configuration | Attack paths behavior; loaded after shared page helpers. |
| [Dashboard/static/pages/base.js](../Dashboard/static/pages/base.js) | Runtime / supporting configuration | Base behavior; loaded after shared page helpers. |
| [Dashboard/static/pages/evidence.js](../Dashboard/static/pages/evidence.js) | Runtime / supporting configuration | Evidence behavior; loaded after shared page helpers. |
| [Dashboard/static/pages/index.js](../Dashboard/static/pages/index.js) | Runtime / supporting configuration | Index behavior; loaded after shared page helpers. |
| [Dashboard/static/pages/policy.js](../Dashboard/static/pages/policy.js) | Runtime / supporting configuration | Policy behavior; loaded after shared page helpers. |
| [Dashboard/static/pages/remediation.js](../Dashboard/static/pages/remediation.js) | Runtime / supporting configuration | Remediation behavior; loaded after shared page helpers. |
| [Dashboard/static/pages/vulnerabilities.js](../Dashboard/static/pages/vulnerabilities.js) | Runtime / supporting configuration | Vulnerabilities behavior; loaded after shared page helpers. |
| [Dashboard/static/readability.css](../Dashboard/static/readability.css) | Runtime / supporting configuration | Supporting presentation, verification or platform configuration. |
| [Dashboard/static/readability.js](../Dashboard/static/readability.js) | Runtime / supporting configuration | Supporting presentation, verification or platform configuration. |
| [Dashboard/static/session.js](../Dashboard/static/session.js) | Runtime / supporting configuration | Supporting presentation, verification or platform configuration. |
| [Dashboard/templates/alerts.html](../Dashboard/templates/alerts.html) | Runtime / supporting configuration | Alerts markup; page behavior is in static/pages. |
| [Dashboard/templates/assets.html](../Dashboard/templates/assets.html) | Runtime / supporting configuration | Assets markup; page behavior is in static/pages. |
| [Dashboard/templates/attack_paths.html](../Dashboard/templates/attack_paths.html) | Runtime / supporting configuration | Attack paths markup; page behavior is in static/pages. |
| [Dashboard/templates/base.html](../Dashboard/templates/base.html) | Runtime / supporting configuration | Base markup; page behavior is in static/pages. |
| [Dashboard/templates/evidence.html](../Dashboard/templates/evidence.html) | Runtime / supporting configuration | Evidence markup; page behavior is in static/pages. |
| [Dashboard/templates/index.html](../Dashboard/templates/index.html) | Runtime / supporting configuration | Index markup; page behavior is in static/pages. |
| [Dashboard/templates/login.html](../Dashboard/templates/login.html) | Runtime / supporting configuration | Login markup; page behavior is in static/pages. |
| [Dashboard/templates/policy.html](../Dashboard/templates/policy.html) | Runtime / supporting configuration | Policy markup; page behavior is in static/pages. |
| [Dashboard/templates/remediation.html](../Dashboard/templates/remediation.html) | Runtime / supporting configuration | Remediation markup; page behavior is in static/pages. |
| [Dashboard/templates/vulnerabilities.html](../Dashboard/templates/vulnerabilities.html) | Runtime / supporting configuration | Vulnerabilities markup; page behavior is in static/pages. |
| [Data_Processing/data_processor.py](../Data_Processing/data_processor.py) | Offline preparation / experiment | data_processor.py |
| [Data_Processing/datacleaner.py](../Data_Processing/datacleaner.py) | Offline preparation / experiment | data_cleaner.py |
| [Data_Processing/ot_cleaner.py](../Data_Processing/ot_cleaner.py) | Offline preparation / experiment | ot_cleaner.py |
| [Data_Processing/update_cve_data.py](../Data_Processing/update_cve_data.py) | Offline preparation / experiment | update_cve_data.py |
| [Database/backup_service.py](../Database/backup_service.py) | Runtime / supporting configuration | Encrypted PostgreSQL backups and restore checks in disposable databases. |
| [Database/create_db.py](../Database/create_db.py) | Runtime / supporting configuration | Create the configured PostgreSQL database for a fresh local installation. |
| [Database/db_ingestor.py](../Database/db_ingestor.py) | Runtime / supporting configuration | CAVE-OT Database Ingestor |
| [Database/db_manager.py](../Database/db_manager.py) | Runtime / supporting configuration | CAVE-OT Database Manager |
| [Database/db_policy_setup.py](../Database/db_policy_setup.py) | Runtime / supporting configuration | Policy Compliance Database Setup |
| [Database/db_query.py](../Database/db_query.py) | Runtime / supporting configuration | CAVE-OT Database Query Tool |
| [Database/db_remediation_setup.py](../Database/db_remediation_setup.py) | Runtime / supporting configuration | Remediation Advisor Database Setup |
| [Database/db_schema.sql](../Database/db_schema.sql) | Runtime / supporting configuration | PostgreSQL schema or migration; review before manual execution. |
| [Database/db_schema_policy.sql](../Database/db_schema_policy.sql) | Runtime / supporting configuration | PostgreSQL schema or migration; review before manual execution. |
| [Database/db_schema_remediation.sql](../Database/db_schema_remediation.sql) | Runtime / supporting configuration | PostgreSQL schema or migration; review before manual execution. |
| [Database/db_setup.py](../Database/db_setup.py) | Runtime / supporting configuration | Initialize the inventory, vulnerability and alert schema. |
| [Database/evidence_store.py](../Database/evidence_store.py) | Runtime / supporting configuration | Analyst attestations and source records survive scans without hiding changes. |
| [Database/file_watcher.py](../Database/file_watcher.py) | Runtime / supporting configuration | Watch the atomic snapshot manifest; retry pending changes after debounce. |
| [Database/graph_projection.py](../Database/graph_projection.py) | Runtime / supporting configuration | Recompute configured path costs after host-side applicability enrichment. |
| [Database/migrate_audit_fixes.py](../Database/migrate_audit_fixes.py) | Runtime / supporting configuration | Idempotent repair with preserved before-images; one transaction per version. |
| [Database/migrate_policy_reviews.py](../Database/migrate_policy_reviews.py) | Runtime / supporting configuration | Idempotent analyst-review ledger setup; preserve all existing decisions. |
| [Database/request_connection.py](../Database/request_connection.py) | Runtime / supporting configuration | Ensure connections close even when handlers return early or raise. |
| [Database/runtime_constraints.py](../Database/runtime_constraints.py) | Runtime / supporting configuration | Additional non-destructive constraints and remediation audit columns. |
| [Database/sync_db.py](../Database/sync_db.py) | Runtime / supporting configuration | CAVE-OT Database Sync |
| [Database/verify_tables.py](../Database/verify_tables.py) | Runtime / supporting configuration | Inspect database tables without changing plant evidence. |
| [docker/docker-compose.yml](../docker/docker-compose.yml) | Runtime / supporting configuration | Supporting presentation, verification or platform configuration. |
| [docker/engine/configure_suricata.py](../docker/engine/configure_suricata.py) | Runtime / supporting configuration | Enable the installed Modbus parser on the simulated plant's service ports. |
| [docker/engine/verify_wheels.py](../docker/engine/verify_wheels.py) | Runtime / supporting configuration | Never install mirror/cache bytes without checking authoritative PyPI hashes. |
| [docker/honeypot/listener.py](../docker/honeypot/listener.py) | Runtime / supporting configuration | listener.py — Lightweight multi-port ICS honeypot for the CAVE-OT Docker testbed. |
| [Model_Evaluation/check_setup.py](../Model_Evaluation/check_setup.py) | Offline preparation / experiment | CAVE-OT Setup Checker |
| [Model_Evaluation/comprehensive_evaluator.py](../Model_Evaluation/comprehensive_evaluator.py) | Offline preparation / experiment | Comprehensive Evaluator for CAVE-OT Model |
| [Model_Evaluation/detailed_metrics_calculator.py](../Model_Evaluation/detailed_metrics_calculator.py) | Offline preparation / experiment | Calculate comprehensive ML metrics for CAVE-OT model |
| [Model_Evaluation/model_evaluator.py](../Model_Evaluation/model_evaluator.py) | Offline preparation / experiment | CAVE-OT Model Evaluator |
| [Model_Evaluation/proper_evaluator.py](../Model_Evaluation/proper_evaluator.py) | Offline preparation / experiment | CAVE-OT Proper Evaluator |
| [Model_Evaluation/proper_evaluator_fixed.py](../Model_Evaluation/proper_evaluator_fixed.py) | Offline preparation / experiment | CAVE-OT Proper Evaluator (FIXED) |
| [Model_Evaluation/test_pipeline.py](../Model_Evaluation/test_pipeline.py) | Offline preparation / experiment | Quick test script to validate the CAVE-OT pipeline |
| [Model_Training/model_trainer.py](../Model_Training/model_trainer.py) | Offline preparation / experiment | CAVE-OT Model Trainer |
| [Model_Training/model_trainer_proper.py](../Model_Training/model_trainer_proper.py) | Offline preparation / experiment | CAVE-OT Model Trainer (Proper Version) |
| [Model_Training/proper_train_test_split.py](../Model_Training/proper_train_test_split.py) | Offline preparation / experiment | Proper Train/Test Split for CAVE-OT |
| [Model_Training/rebuild_from_corpus.py](../Model_Training/rebuild_from_corpus.py) | Offline preparation / experiment | Rebuild retrieval indexes from preserved CVE corpora, without inventing labels. |
| [Model_Training/train_and_evaluate.py](../Model_Training/train_and_evaluate.py) | Offline preparation / experiment | CAVE-OT Model Training and Evaluation |
| [monitoring/__init__.py](../monitoring/__init__.py) | Monitoring engine feature (monitoring) | Passive monitoring engine (runs inside the Docker engine container) and the host-side Docker controller. |
| [monitoring/anomaly_detector.py](../monitoring/anomaly_detector.py) | Monitoring engine feature (monitoring) | CAVE-OT Anomaly Detector |
| [monitoring/cave_monitor.py](../monitoring/cave_monitor.py) | Monitoring engine feature (monitoring) | Coordinate isolated testbed traffic, capture and versioned monitoring cycles. |
| [monitoring/docker_backend.py](../monitoring/docker_backend.py) | Monitoring engine feature (monitoring) | Run the same Compose project through native Docker or installed WSL Docker. |
| [monitoring/ids_context.py](../monitoring/ids_context.py) | Monitoring engine feature (monitoring) | Timestamped IDS evidence used in a finite recent scoring window. |
| [monitoring/smart_discover.py](../monitoring/smart_discover.py) | Monitoring engine feature (monitoring) | Extract observed endpoint and protocol metadata from captured testbed traffic. |
| [Policy_Compliance/analyze_dataset.py](../Policy_Compliance/analyze_dataset.py) | Runtime / supporting configuration | Analyze the policy dataset to understand why we get 100% accuracy |
| [Policy_Compliance/policy_engine.py](../Policy_Compliance/policy_engine.py) | Runtime / supporting configuration | Deterministic plant policy checks. Standards references are rationale, |
| [Policy_Compliance/policy_gatekeeper.py](../Policy_Compliance/policy_gatekeeper.py) | Runtime / supporting configuration | CAVE-OT Policy Gatekeeper |
| [Policy_Compliance/policy_integrator.py](../Policy_Compliance/policy_integrator.py) | Runtime / supporting configuration | Compatibility entry point for the shared deterministic policy service. |
| [Policy_Compliance/policy_model_trainer.py](../Policy_Compliance/policy_model_trainer.py) | Runtime / supporting configuration | Policy Compliance Model Trainer |
| [Policy_Compliance/policy_predictor.py](../Policy_Compliance/policy_predictor.py) | Runtime / supporting configuration | Updated Policy Compliance Predictor with better explanations |
| [Policy_Compliance/policy_preprocessor.py](../Policy_Compliance/policy_preprocessor.py) | Runtime / supporting configuration | Policy Compliance Data Preprocessor |
| [Policy_Compliance/policy_reviews.py](../Policy_Compliance/policy_reviews.py) | Runtime / supporting configuration | Separate, append-only analyst decisions tied to policy evidence snapshots. |
| [Policy_Compliance/policy_service.py](../Policy_Compliance/policy_service.py) | Runtime / supporting configuration | One transaction-backed evaluator for manual and monitoring checks. |
| [Remediation/refresh_sources.py](../Remediation/refresh_sources.py) | Runtime / supporting configuration | Refresh selected authoritative CVE records without replacing legacy models. |
| [Remediation/remediation_advisor.py](../Remediation/remediation_advisor.py) | Runtime / supporting configuration | CAVE-OT Remediation Advisor — Groq Edition |
| [Remediation/retrieval.py](../Remediation/retrieval.py) | Runtime / supporting configuration | Retrieve CVE-specific records and analyst-preserved advisory passages. |
| [Remediation/source_records.py](../Remediation/source_records.py) | Runtime / supporting configuration | On-demand authoritative NVD retrieval. No arbitrary URL fetching. |
| [Remediation/source_refresh.py](../Remediation/source_refresh.py) | Runtime / supporting configuration | Keep NVD source records current without analyst clicks. |
| [Remediation/verify_provider.py](../Remediation/verify_provider.py) | Runtime / supporting configuration | Verify Groq connectivity without printing or storing credentials. |
| [risk_scoring/__init__.py](../risk_scoring/__init__.py) | Monitoring engine feature (risk_scoring) | Contextual risk formula: CVSS 3.1 parsing, OT context weights and the final 0-10 risk score. |
| [risk_scoring/contextual_risk.py](../risk_scoring/contextual_risk.py) | Monitoring engine feature (risk_scoring) | FIRST CVSS severity plus explicitly custom operational prioritization. |
| [risk_scoring/cvss31.py](../risk_scoring/cvss31.py) | Monitoring engine feature (risk_scoring) | FIRST CVSS v3.1 equations, sections 6-7 and Appendix A. |
| [risk_scoring/risk_policy.py](../risk_scoring/risk_policy.py) | Monitoring engine feature (risk_scoring) | Project parameters, not numerical NIST/NERC requirements. |
| [run_complete_system.bat](../run_complete_system.bat) | Runtime / supporting configuration | Supporting presentation, verification or platform configuration. |
| [run_docker_stack.bat](../run_docker_stack.bat) | Runtime / supporting configuration | Supporting presentation, verification or platform configuration. |
| [Testing/auth_helpers.py](../Testing/auth_helpers.py) | Verification / maintenance | Authenticate a local validation run without printing account credentials. |
| [Testing/benchmark_runtime.py](../Testing/benchmark_runtime.py) | Verification / maintenance | Reproducible component timing; synthetic inputs do not measure accuracy. |
| [Testing/ids_live_probe.py](../Testing/ids_live_probe.py) | Verification / maintenance | Controlled read/write signatures against the Docker-only canned endpoint. |
| [Testing/ids_offline_rule_probe.py](../Testing/ids_offline_rule_probe.py) | Verification / maintenance | Check that Modbus reads do not trigger the single-register-write rule. |
| [Testing/replay_end_to_end.py](../Testing/replay_end_to_end.py) | Verification / maintenance | Replay actual modules using isolated synthetic traffic and generated model fixtures. |
| [Testing/review_ui.js](../Testing/review_ui.js) | Verification / maintenance | Supporting presentation, verification or platform configuration. |
| [Testing/run_remediation_demo.py](../Testing/run_remediation_demo.py) | Verification / maintenance | Isolated, resettable remediation demo on localhost:5001. No plant changes. |
| [Testing/run_tests.py](../Testing/run_tests.py) | Verification / maintenance | CAVE-OT Test Runner |
| [Testing/test_all.bat](../Testing/test_all.bat) | Verification / maintenance | Supporting presentation, verification or platform configuration. |
| [Testing/test_all.sh](../Testing/test_all.sh) | Verification / maintenance | Supporting presentation, verification or platform configuration. |
| [Testing/test_data/check_dataset.py](../Testing/test_data/check_dataset.py) | Verification / maintenance | Check the policy dataset |
| [Testing/test_data/check_policy_tables.py](../Testing/test_data/check_policy_tables.py) | Verification / maintenance | Check if policy tables exist in database |
| [Testing/test_data/test_model_features.py](../Testing/test_data/test_model_features.py) | Verification / maintenance | Test to see what features the model expects |
| [Testing/unit_tests/test_risk_scoring.py](../Testing/unit_tests/test_risk_scoring.py) | Verification / maintenance | Compatibility runner for production contextual-risk regression tests. |
| [Testing/verify_ai_remediation.py](../Testing/verify_ai_remediation.py) | Verification / maintenance | One real provider call through the evidence/review flow in a disposable schema. |
| [Testing/verify_live_monitoring.py](../Testing/verify_live_monitoring.py) | Verification / maintenance | Verify fresh container→capture→snapshot→PostgreSQL→dashboard operation. |
| [Testing/verify_refactor_equivalence.py](../Testing/verify_refactor_equivalence.py) | Verification / maintenance | Compare policy/applicability refactors with a preserved source snapshot. |
| [tests/__init__.py](../tests/__init__.py) | Verification / maintenance | CAVE-OT automated regression test package. |
| [tests/conftest.py](../tests/conftest.py) | Verification / maintenance | tests/conftest.py |
| [tests/test_alert_graph_ui.py](../tests/test_alert_graph_ui.py) | Verification / maintenance | Regression coverage for alert graph ui. |
| [tests/test_attack_path.py](../tests/test_attack_path.py) | Verification / maintenance | tests/test_attack_path.py — Unit tests for attack_path.py |
| [tests/test_attack_path_integration.py](../tests/test_attack_path_integration.py) | Verification / maintenance | tests/test_attack_path_integration.py — Integration tests for attack_path.py |
| [tests/test_attack_path_props.py](../tests/test_attack_path_props.py) | Verification / maintenance | tests/test_attack_path_props.py — Hypothesis property-based tests for attack_path.py |
| [tests/test_availability_demo.py](../tests/test_availability_demo.py) | Verification / maintenance | The opt-in availability demo suppresses traffic without inventing database state. |
| [tests/test_cve_matching.py](../tests/test_cve_matching.py) | Verification / maintenance | Regression coverage for cve matching. |
| [tests/test_docker_backend.py](../tests/test_docker_backend.py) | Verification / maintenance | Regression coverage for docker backend. |
| [tests/test_evidence_database.py](../tests/test_evidence_database.py) | Verification / maintenance | Regression coverage for evidence database. |
| [tests/test_evidence_flow.py](../tests/test_evidence_flow.py) | Verification / maintenance | Regression coverage for evidence flow. |
| [tests/test_ids_evidence.py](../tests/test_ids_evidence.py) | Verification / maintenance | Regression coverage for ids evidence. |
| [tests/test_ids_rules.py](../tests/test_ids_rules.py) | Verification / maintenance | Rule explanations shown in the alert signature popup. |
| [tests/test_monitoring_view.py](../tests/test_monitoring_view.py) | Verification / maintenance | Regression coverage for monitoring view. |
| [tests/test_new_workflows.py](../tests/test_new_workflows.py) | Verification / maintenance | Regression coverage for new workflows. |
| [tests/test_policy_database_flow.py](../tests/test_policy_database_flow.py) | Verification / maintenance | Opt-in real PostgreSQL tests in a disposable schema; no production writes. |
| [tests/test_policy_manual_review.py](../tests/test_policy_manual_review.py) | Verification / maintenance | Policy review regressions; live SQL checks opt in through the existing fixture. |
| [tests/test_remediation_fingerprint.py](../tests/test_remediation_fingerprint.py) | Verification / maintenance | Advice fingerprints must not depend on how a row was loaded. |
| [tests/test_remediation_ui.py](../tests/test_remediation_ui.py) | Verification / maintenance | Regression coverage for remediation ui. |
| [tests/test_risk_formula.py](../tests/test_risk_formula.py) | Verification / maintenance | Independent regression checks for the cave-ot-3 custom priority contract. |
| [tests/test_risk_standards.py](../tests/test_risk_standards.py) | Verification / maintenance | Regression coverage for risk standards. |
| [tests/test_scan_controls.py](../tests/test_scan_controls.py) | Verification / maintenance | Regression coverage for scan controls. |
| [tests/test_scheduled_cve_refresh.py](../tests/test_scheduled_cve_refresh.py) | Verification / maintenance | Check cursor completeness and rollback without network or production writes. |
| [tests/test_security.py](../tests/test_security.py) | Verification / maintenance | Regression coverage for security. |
| [tests/test_source_refresh.py](../tests/test_source_refresh.py) | Verification / maintenance | Automatic NVD refresh: pacing, throttling stop and due-date logic. |
| [tests/test_sync_db_attack_paths.py](../tests/test_sync_db_attack_paths.py) | Verification / maintenance | tests/test_sync_db_attack_paths.py — Unit tests for sync_db.py's attack-path ingestion |
| [tests/test_unassessed_path_cost.py](../tests/test_unassessed_path_cost.py) | Verification / maintenance | Regression coverage for unassessed path cost. |
| [tests/test_vulnerability_cards.py](../tests/test_vulnerability_cards.py) | Verification / maintenance | Regression coverage for vulnerability cards. |
| [tests/ui/template_source.js](../tests/ui/template_source.js) | Verification / maintenance | Supporting presentation, verification or platform configuration. |
| [tests/ui/test_alert_graph_ui.js](../tests/ui/test_alert_graph_ui.js) | Verification / maintenance | Supporting presentation, verification or platform configuration. |
| [tests/ui/test_policy_manual_review.js](../tests/ui/test_policy_manual_review.js) | Verification / maintenance | Supporting presentation, verification or platform configuration. |
| [tests/ui/test_remediation_recovery.js](../tests/ui/test_remediation_recovery.js) | Verification / maintenance | Supporting presentation, verification or platform configuration. |
| [tests/ui/test_remediation_workflow.js](../tests/ui/test_remediation_workflow.js) | Verification / maintenance | Supporting presentation, verification or platform configuration. |
| [tests/ui/test_scan_controls.js](../tests/ui/test_scan_controls.js) | Verification / maintenance | Supporting presentation, verification or platform configuration. |
| [tests/ui/test_vulnerability_cards.js](../tests/ui/test_vulnerability_cards.js) | Verification / maintenance | Supporting presentation, verification or platform configuration. |
| [tools/build_source_index.py](../tools/build_source_index.py) | Verification / maintenance | Generate a source index without importing scripts or inspecting ignored data. |
| [tools/check_quality.py](../tools/check_quality.py) | Verification / maintenance | Run repeatable source checks, then the explicitly selected regression scope. |
| [tools/scheduled_cve_refresh.py](../tools/scheduled_cve_refresh.py) | Verification / maintenance | Refresh recent NVD data and a resumable historical backlog, then stage deployment. |
| [tools/verify_data_flow.py](../tools/verify_data_flow.py) | Verification / maintenance | Read live database integrity and observe fresh scans; roll back a temporary write probe. |
| [update_cve_model.bat](../update_cve_model.bat) | Runtime / supporting configuration | Supporting presentation, verification or platform configuration. |
| [vulnerability_matching/__init__.py](../vulnerability_matching/__init__.py) | Monitoring engine feature (vulnerability_matching) | Matches discovered devices to CVEs and decides whether each CVE applies to the device's firmware. |
| [vulnerability_matching/cve_applicability.py](../vulnerability_matching/cve_applicability.py) | Monitoring engine feature (vulnerability_matching) | Product recognition and evidence-based firmware applicability. |
| [vulnerability_matching/cve_discovery.py](../vulnerability_matching/cve_discovery.py) | Monitoring engine feature (vulnerability_matching) | CAVE-OT CVE Discovery Script |
