r"""
Shared path constants for the offline CVE-processing/training pipeline
(Data_Processing/*.py, Model_Training/model_trainer.py, and the
update_cve_data.py orchestrator that calls them all in-process).

Previously each of those scripts hardcoded its own copy of
DATASET_FOLDER = r"D:\Downloads\CAVE-OT Datasets" — fine when each was run
standalone by hand, but update_cve_data.py imports and calls them directly,
so their path logic has to actually agree. One shared source instead of
five independent copies.
"""

import os


def load_environment(path):
    """Load literal KEY=value settings without executing shell expressions.

    Values already supplied by the process always take precedence.
    """
    import re
    from pathlib import Path

    source = Path(path)
    if not source.is_file():
        return
    for line in source.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        key = key.strip()
        if not separator or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise ValueError("Invalid environment setting")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        os.environ.setdefault(key, value)


# This file lives in <project>/common/, so the project root is one folder up.
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

load_environment(os.path.join(REPO_ROOT, ".env"))

DATASET_FOLDER = os.path.join(REPO_ROOT, "Datasets")
MODEL_FOLDER = os.path.join(REPO_ROOT, "model")

RUNTIME_FOLDER = os.environ.get("CAVE_OT_RUNTIME_DIR", os.path.join(REPO_ROOT, "docker", "shared"))
ENGINE_FOLDER = os.environ.get(
    "CAVE_OT_ENGINE_DIR", REPO_ROOT if os.name != "nt" else RUNTIME_FOLDER
)
DB_CONFIG = {
    "host": os.environ.get("CAVE_OT_DB_HOST", "localhost"),
    "port": int(os.environ.get("CAVE_OT_DB_PORT", "5432")),
    "dbname": os.environ.get("CAVE_OT_DB_NAME", "cave_ot"),
    "user": os.environ.get("CAVE_OT_DB_USER", "postgres"),
    "password": os.environ.get("CAVE_OT_DB_PASSWORD", ""),
    "connect_timeout": 5,
}
DB_SCHEMA = os.environ.get("CAVE_OT_DB_SCHEMA")
if DB_SCHEMA:
    import re

    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", DB_SCHEMA):
        raise ValueError("Invalid database schema")
    DB_CONFIG["options"] = "-c search_path=" + DB_SCHEMA
