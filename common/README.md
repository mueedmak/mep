# Shared helpers

Small helpers used by every feature: project paths and database settings, input validation, and safe file writing.

| File | What it does |
|---|---|
| `pipeline_paths.py` | Shared path constants for the offline CVE-processing/training pipeline |
| `snapshot_io.py` | Publish complete immutable monitoring cycles; partial writes never ingest. |
| `validation.py` | Validation at pipeline and API boundaries. Missing evidence stays missing. |

See [PROJECT_STRUCTURE.md](../PROJECT_STRUCTURE.md) for how this folder fits into the whole system.
