# CAVE-OT analyst demonstration guide

Show how observations, source evidence and analyst judgment lead to reviewed
advice. Keep simulated identity, potential findings and confirmed assessments
visibly distinct.

## Start and sign in

Install `requirements.txt`, configure the root `.env`, then run
`run_complete_system.bat`. Alternatively, start Docker with
`python docker_backend.py compose up -d --build`, then run
`python Dashboard/app.py`. The dashboard owns migrations, ingestion supervision
and encrypted backups; do not start a separate watcher.

Open `http://127.0.0.1:5000`. First startup creates the `admin` account and saves
its generated password and TOTP enrollment secret in `.local/admin-bootstrap.txt`.
Enroll an authenticator, store the credentials securely and remove that file.
TOTP codes cannot be reused. Analyst/admin accounts require MFA; viewers cannot
write records. Use `Dashboard/manage_users.py` to create additional accounts.

## Present the analyst workflow

1. Show monitoring state, fresh assets, potential CVEs and alerts. Stored scans remain available when monitoring stops.
2. Open Evidence review. Record an inventory decision and its source. Inventory approval alone does not establish applicability.
3. Verify vendor, exact product and firmware against genuine evidence. Corrected values are separate from raw observations. Enter patch/lifecycle facts only when established.
4. Retrieve the NVD record. Simple supported CPE/version constraints can be assessed automatically. For complex cases, review every prerequisite and record the separate analyst assessment with its source, rationale and conditions.
5. Preserve a relevant vendor advisory passage from an NVD-listed reference. It is labeled analyst-preserved text, not automatically verified content.
6. Open Remediation Advisor and generate advice for a current confirmed high/critical finding. Show retrieved context, model identity, maintenance window and gatekeeper reasons.
7. Enter a review note, then approve, reject or defer. Approval records a decision and does not patch a device. Unsafe advice cannot be approved.
8. Demonstrate firmware/source invalidation in an isolated test. Do not change production evidence merely to force a demonstration through.
9. Show the potential graph and seven-edge limit. Explain connectivity assumptions and heuristic costs; do not claim an exploit chain was demonstrated.

## Repeatable verification

```powershell
python -m pip install -r requirements-dev.txt
$env:CAVE_OT_TEST_DB='1'
python -m pytest tests -q -p no:cacheprovider
python Testing/verify_live_monitoring.py --report Testing/reports/live-monitoring-current.json
python Testing/benchmark_runtime.py
python Database/backup_service.py --verify-restore
```

`python Testing/verify_ai_remediation.py` makes one real provider call through a
deliberately fictional fixture in a disposable schema. It verifies integration,
not actual vulnerability or advice accuracy, and never confirms production findings.

## Stop and recover

Stop the dashboard with Ctrl+C so it terminates its watcher. Run
`python docker_backend.py compose down` to stop the testbed and release its WSL
keeper. PostgreSQL records remain intact.

Encrypted dumps in `.local/backups` require `.local/backup.key` for recovery.
Preserve the key and account/session material securely off the laptop. The restore
checker uses a disposable database. A local restore does not establish disaster
recovery, uptime or zero data loss. Use `IMPLEMENTATION_STATUS.md` for the full
list of remaining evaluation and deployment requirements.
