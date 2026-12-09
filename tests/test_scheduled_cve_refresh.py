"""Check cursor completeness and rollback without network or production writes."""

import subprocess
from datetime import datetime
from pathlib import Path

import pytest

from tools import scheduled_cve_refresh as refresh


def test_cursor_resumes_without_skipping_pages():
    initial = {"start": "2026-01-01T00:00:00.000", "end": None, "index": 0}
    seen = []

    def fetch(start, end, index):
        seen.append(index)
        return {
            "totalResults": 3,
            "startIndex": index,
            "vulnerabilities": [{"cve": {"id": str(i)}} for i in range(index, min(index + 2, 3))],
        }

    cutoff = datetime(2026, 1, 2)
    rows, cursor = refresh.collect(initial, cutoff, 1, fetch)
    assert len(rows) == 2 and cursor["index"] == 2
    assert initial["index"] == 0
    rows, cursor = refresh.collect(cursor, cutoff, 1, fetch)
    assert len(rows) == 1 and cursor["index"] == 0
    assert datetime.fromisoformat(cursor["start"]) == cutoff
    assert seen == [0, 2]


def test_empty_page_with_remaining_results_is_failure():
    with pytest.raises(ValueError, match="pagination"):
        refresh.collect(
            {"start": "2026-01-01", "index": 0},
            datetime(2026, 1, 2),
            1,
            lambda *args: {"totalResults": 5, "startIndex": 0, "vulnerabilities": []},
        )


def test_failed_deployment_restores_previous_files(tmp_path, monkeypatch):
    dataset, models = tmp_path / "stage/Datasets", tmp_path / "stage/model"
    live_data, live_models = tmp_path / "Datasets", tmp_path / "model"
    for path in [dataset, models, live_data, live_models]:
        path.mkdir(parents=True)
    for name in ["example.pkl", "training_manifest.json"]:
        (models / name).write_text("new")
        (live_models / name).write_text("old")
    (dataset / "training_ready.csv").write_text("new-data")
    (live_data / "training_ready.csv").write_text("old-data")
    monkeypatch.setattr(refresh, "LOCAL", tmp_path / "local")
    monkeypatch.setattr(refresh, "DATASET_FOLDER", str(live_data))
    monkeypatch.setattr(refresh, "MODEL_FOLDER", str(live_models))
    monkeypatch.setattr(refresh, "FILES", ["example.pkl"])
    calls = []

    def run(*args, **kwargs):
        calls.append(args)
        if len(calls) == 1:
            raise subprocess.CalledProcessError(1, "build")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(refresh.subprocess, "run", run)
    with pytest.raises(subprocess.CalledProcessError):
        refresh.deploy(dataset, models)
    assert len(calls) == 2
    assert (live_models / "example.pkl").read_text() == "old"
    assert (live_data / "training_ready.csv").read_text() == "old-data"
    assert not refresh.STATE.is_relative_to(Path(live_models))
