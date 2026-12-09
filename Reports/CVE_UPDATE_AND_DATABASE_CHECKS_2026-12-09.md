# Scheduled CVE refresh and database verification

## Schedule

Windows Task Scheduler task: **CAVE-OT CVE Data Refresh**. Changed at the user's request from hourly to **weekly, Sundays at 04:00 local time (Asia/Karachi)**. It runs while the configured user is logged in. It starts missed work when available, does not wake the laptop, and does not start on battery power. An already running job continues if the power source changes. Overlapping task instances are ignored, with an additional OS file lock in the Python runner. Historical catch-up is still bounded per run, so changing to weekly also slows completion of the backlog.

Installer: `tools/install_cve_schedule.ps1`. Runner: `tools/run_cve_refresh.ps1` and `tools/scheduled_cve_refresh.py`. `update_cve_model.bat` uses the staged runner as well. The old `Data_Processing/update_cve_data.py` supplies parsing/download helpers, but its original in-place orchestration is not the scheduled entry point.

## What the refresh rebuilds

This job fits TF-IDF vectorizers and sparse document matrices for general and OT CVE retrieval. The text corpus weights vendor/product terms and includes vulnerability descriptions. The OT index shares the general vocabulary but fits OT-specific document weights. These artifacts support cosine-similarity candidate retrieval. They do not constitute a trained risk classifier.

It does not retrain Groq's remediation model, tune the custom risk formula, or retrain Isolation Forest. EPSS and KEV values come from their downloaded source snapshots, not from the TF-IDF training process.

## Freshness and safety boundaries

- Public NVD requests are paced and retried. Successful pages are cached locally.
- Each run requests recent changes and a bounded historical batch. The historical catch-up starts conservatively on 1 April 2026 because the old source cutoff is uncertain.
- Historical pagination has its own cursor. Completing a recent refresh does not claim that all historical gaps have closed.
- Staging happens under `.local/cve-update/stage/`. Cleaning, row-count sanity checks and matrix/vocabulary validation precede publication.
- The prior release is preserved in `.local/cve-update/previous/`. Deployment uses the configured Docker backend, including WSL, and checks hashes of all six model artifacts inside the running container.
- Checkpoints advance only after successful deployment. Deployment failure restores prior host datasets/models and attempts redeployment of that prior release.
- Runtime state: `.local/cve-update/status.json` and `state.json`. Logs: `.local/cve-update/logs/`. Local files and credentials remain excluded from Git.

The first launcher run stopped on stderr output during cleaning and left a stale TRAINING label. The corrected launcher separates stdout/stderr and reports unsuccessful exits as FAILED. Later versions distinguish CLEANING and TRAINING phases explicitly. A success claim requires a saved OK state, matching deployed hashes and fresh scan ingestion.

## Database evidence already verified

`tools/verify_data_flow.py` recorded successful temporary transactional insert/update/read and rollback, zero orphaned asset/finding/alert/policy links, zero duplicate asset or finding keys, valid score ranges and validated foreign keys. Seven database-backed APIs returned HTTP 200. Two checksum-valid monitoring cycles showed advancing asset observation and vulnerability update timestamps.

Evidence: `Testing/reports/data-flow-2026-12-09.json`. The probe does not persist fabricated production rows.

An encrypted backup restored into a fresh disposable database with 15 assets, 187 finding associations and 15 policy assessments, leaving production unchanged. Evidence: `Testing/reports/backup-scheduler-check-2026-12-09.json`.

The regression run passed 245 tests, with database integration enabled and zero failures or skips. Evidence: `Testing/reports/scheduler-database-2026-12-09.xml`.

## First successful scheduled release

The retry completed at **14:58 PKT on 9 December 2026**, with Windows Task Scheduler exit code **0**. It processed 13,640 returned NVD records and published validated general/OT indexes with **222,907** and **6,021** rows respectively. All six deployed artifact hashes matched the staged release.

The completed recent window extends through **14:40:47 PKT**, with an overlap retained for the next refresh. The historical cursor advanced 10,000 entries into the first April–July window. Historical catch-up remains incomplete and is not represented as a fully current historical corpus.

Post-deployment ingestion evidence is saved separately in `Testing/reports/data-flow-after-refresh-2026-12-09.json`. At one live capture the dashboard displayed **188 potential asset–CVE associations**, zero confirmed findings and 15 inventory records. Counts may change with subsequent updates and asset evidence; a higher count is not itself a correctness measure.

These checks establish the observed software/data flow. They do not establish prioritization accuracy, advice safety, universal uptime or completion of historical NVD catch-up.
