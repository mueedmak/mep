"""Refresh recent NVD data and a resumable historical backlog, then stage deployment.

Windows Task Scheduler invokes this bounded job. Public API requests are paced,
models train in isolation, and checkpoints advance only after deployment succeeds.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from common.pipeline_paths import DATASET_FOLDER, MODEL_FOLDER
from common.snapshot_io import atomic_json

LOCAL = ROOT / ".local" / "cve-update"
STATE = LOCAL / "state.json"
STATUS = LOCAL / "status.json"
FILES = [
    "general_vectorizer.pkl",
    "general_matrix.pkl",
    "cve_database.pkl",
    "ot_vectorizer.pkl",
    "ot_matrix.pkl",
    "ot_cve_database.pkl",
]


def stamp(value):
    return value.strftime("%Y-%m-%dT%H:%M:%S.000")


def read_json(path, default):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


@contextmanager
def job_lock():
    LOCAL.mkdir(parents=True, exist_ok=True)
    with (LOCAL / "refresh.lock").open("a+b") as handle:
        handle.seek(0)
        handle.write(b"0")
        handle.flush()
        handle.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def collect(cursor, cutoff, pages, request_page):
    """Return a bounded batch and a new cursor without modifying caller state."""
    cursor = dict(cursor)
    records = []
    for _ in range(pages):
        start = datetime.fromisoformat(cursor["start"])
        if start >= cutoff:
            break
        end = (
            datetime.fromisoformat(cursor["end"])
            if cursor.get("end")
            else min(start + timedelta(days=119), cutoff)
        )
        cursor["end"] = stamp(end)
        index = cursor.get("index", 0)
        result = request_page(stamp(start), stamp(end), index)
        total = result.get("totalResults")
        items = result.get("vulnerabilities")
        if (
            isinstance(total, bool)
            or not isinstance(total, int)
            or total < 0
            or not isinstance(items, list)
            or result.get("startIndex") != index
            or (index < total and not items)
        ):
            raise ValueError("NVD returned invalid or incomplete pagination")
        records.extend(items)
        next_index = index + len(items)
        if next_index >= total:
            cursor.update(start=stamp(end), end=None, index=0)
        else:
            cursor["index"] = next_index
    return records, cursor


class NvdPages:
    """Cache successful pages and pace all requests, including retry attempts."""

    def __init__(self):
        self.last_call = 0
        self.key = os.environ.get("NVD_API_KEY")

    def __call__(self, start, end, index):
        import requests

        params = dict(
            lastModStartDate=start, lastModEndDate=end, startIndex=index, resultsPerPage=2000
        )
        name = hashlib.sha256(json.dumps(params, sort_keys=True).encode()).hexdigest()
        cache = LOCAL / "pages" / (name + ".json")
        if cache.exists():
            return read_json(cache, {})
        error = None
        for attempt in range(4):
            time.sleep(max(0, (0.7 if self.key else 6.5) - (time.monotonic() - self.last_call)))
            self.last_call = time.monotonic()
            try:
                response = requests.get(
                    "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    params=params,
                    headers={"apiKey": self.key} if self.key else {},
                    timeout=(10, 90),
                )
                response.raise_for_status()
                data = response.json()
                if "totalResults" not in data or "vulnerabilities" not in data:
                    raise ValueError("Incomplete NVD response")
                atomic_json(cache, data)
                print(
                    f"NVD page {index}: {len(data['vulnerabilities'])} / {data['totalResults']}",
                    flush=True,
                )
                return data
            except (requests.RequestException, ValueError) as exc:
                error = exc
                if attempt < 3:
                    time.sleep(30 * (attempt + 1))
        raise RuntimeError("NVD page retrieval failed after retries") from error


def train_and_validate(dataset, models):
    """Use existing cleaning/training implementations with isolated output paths."""
    from Data_Processing import datacleaner, ot_cleaner
    from Model_Training import model_trainer

    ot_cleaner.clean(str(dataset))
    datacleaner.DATASET_FOLDER = str(dataset)
    datacleaner.main()
    for name in ("training_ready.csv", "ot_training_ready.csv"):
        import pandas as pd

        count = len(pd.read_csv(dataset / name))
        baseline = len(pd.read_csv(Path(DATASET_FOLDER) / name))
        if count < max(1, baseline * 0.95):
            raise ValueError(f"Staged {name} lost more than five percent of rows")
    model_trainer.DATASET_FOLDER = str(dataset)
    model_trainer.OUTPUT_FOLDER = str(models)
    atomic_json(STATUS, {"state": "TRAINING", "updated_at": datetime.now(timezone.utc).isoformat()})
    model_trainer.main()
    import joblib

    counts = {}
    for prefix, db in (("general", "cve_database"), ("ot", "ot_cve_database")):
        vectorizer = joblib.load(models / (prefix + "_vectorizer.pkl"))
        matrix = joblib.load(models / (prefix + "_matrix.pkl"))
        frame = joblib.load(models / (db + ".pkl"))
        if (
            matrix.shape != (len(frame), len(vectorizer.vocabulary_))
            or frame.cve_id.duplicated().any()
        ):
            raise ValueError("Staged model dimensions or CVE uniqueness are invalid")
        vectorizer.transform(["siemens s7 plc"])
        counts[prefix] = len(frame)
    return counts


def deploy(dataset, models):
    """Keep a full prior release and restore it if publication or Docker fails."""
    previous = LOCAL / "previous"
    for folder in ("model", "Datasets"):
        (previous / folder).mkdir(parents=True, exist_ok=True)
    pairs = [(models / n, Path(MODEL_FOLDER) / n) for n in FILES + ["training_manifest.json"]]
    pairs += [(p, Path(DATASET_FOLDER) / p.name) for p in dataset.iterdir() if p.is_file()]
    existed = {}
    for _, dst in pairs:
        existed[str(dst)] = dst.exists()
        if dst.exists():
            shutil.copy2(dst, previous / dst.parent.name / dst.name)
    try:
        for src, dst in pairs:
            temporary = dst.with_name(dst.name + ".updating")
            shutil.copy2(src, temporary)
            os.replace(temporary, dst)
        subprocess.run(
            [sys.executable, str(ROOT / "monitoring" / "docker_backend.py"), "compose", "up", "-d", "--build"],
            cwd=ROOT,
            check=True,
            timeout=1800,
        )
        # Verify the running container really contains the published model bytes.
        code = "import hashlib,json,pathlib;print(json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in pathlib.Path('model').glob('*.pkl')}))"
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "monitoring" / "docker_backend.py"),
                "compose",
                "exec",
                "-T",
                "engine",
                "python3",
                "-c",
                code,
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        live = json.loads(result.stdout.strip())
        if any(live.get(n) != hashlib.sha256((models / n).read_bytes()).hexdigest() for n in FILES):
            raise ValueError("Deployed model hashes differ from the staged release")
    except Exception:
        for _, dst in pairs:
            if existed[str(dst)]:
                shutil.copy2(previous / dst.parent.name / dst.name, dst)
            else:
                dst.unlink(missing_ok=True)
        subprocess.run(
            [sys.executable, str(ROOT / "monitoring" / "docker_backend.py"), "compose", "up", "-d", "--build"],
            cwd=ROOT,
            timeout=1800,
            check=True,
        )
        raise


def refresh(pages):
    import pandas as pd

    from Data_Processing import data_processor
    from Data_Processing import update_cve_data as legacy

    LOCAL.mkdir(parents=True, exist_ok=True)
    state = read_json(STATE, {})
    plan_file = LOCAL / "pending.json"
    plan = read_json(plan_file, {})
    if plan.get("input_state") != state:
        plan = {}
    if not plan:
        plan = {
            "input_state": state,
            "until": stamp(datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=5)),
        }
        atomic_json(plan_file, plan)
    until = datetime.fromisoformat(plan["until"])
    recent_start = state.get("recent_start", stamp(until - timedelta(days=1)))
    recent = state.get("recent_cursor", {"start": recent_start, "end": None, "index": 0})
    target = datetime.fromisoformat(state.get("backfill_target", recent_start))
    backlog = state.get(
        "backfill_cursor", {"start": "2026-04-01T00:00:00.000", "end": None, "index": 0}
    )
    atomic_json(
        STATUS,
        {
            "state": "FETCHING",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "historical_catchup_complete": datetime.fromisoformat(backlog["start"]) >= target,
        },
    )
    fetch = NvdPages()
    recent_items, recent = collect(recent, until, pages, fetch)
    old_items, backlog = collect(backlog, target, pages, fetch)
    # The API returns current versions even when queried through an older window.
    records = {item["cve"]["id"]: item for item in old_items + recent_items}
    rejected = {key for key, item in records.items() if item["cve"].get("vulnStatus") == "Rejected"}
    rows = [row for item in records.values() if (row := data_processor.parse_nvd_item(item))]
    source = Path(DATASET_FOLDER)
    baseline = pd.read_csv(
        source
        / (
            "processed_cves.csv"
            if (source / "processed_cves.csv").exists()
            else "training_ready.csv"
        )
    )
    combined = pd.concat([baseline, pd.DataFrame(rows)], ignore_index=True).drop_duplicates(
        "cve_id", keep="last"
    )
    combined = combined[~combined.cve_id.isin(rejected)]
    dataset = LOCAL / "stage" / "Datasets"
    models = LOCAL / "stage" / "model"
    dataset.mkdir(parents=True, exist_ok=True)
    models.mkdir(parents=True, exist_ok=True)
    legacy.DATASET_FOLDER = str(dataset)
    epss, kev = legacy.refresh_epss_kev()
    combined["epss"] = combined.cve_id.map(epss).fillna(0.0)
    combined["kev"] = combined.cve_id.isin(kev).astype(int)
    data_processor.clean_and_save(combined, str(dataset))
    atomic_json(
        STATUS,
        {
            "state": "CLEANING",
            "nvd_records_received": len(records),
            "updated_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    counts = train_and_validate(dataset, models)
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "rows": counts,
        "hashes": {n: hashlib.sha256((models / n).read_bytes()).hexdigest() for n in FILES},
        "coverage": "Recent deltas plus resumable historical catch-up; see updater state",
    }
    atomic_json(models / "training_manifest.json", manifest)
    atomic_json(STATUS, {"state": "DEPLOYING", "rows": counts})
    deploy(dataset, models)
    caught_up = datetime.fromisoformat(backlog["start"]) >= target
    recent_complete = datetime.fromisoformat(recent["start"]) >= until
    if recent_complete:
        recent = {"start": stamp(until - timedelta(minutes=30)), "end": None, "index": 0}
    state = {
        "last_success_utc": datetime.now(timezone.utc).isoformat(),
        "recent_cursor": recent,
        "recent_start": recent_start,
        "recent_through": stamp(until) if recent_complete else state.get("recent_through"),
        "backfill_target": stamp(target),
        "backfill_cursor": backlog,
        "historical_catchup_complete": caught_up,
        "rows": counts,
        "last_nvd_records": len(records),
    }
    atomic_json(STATE, state)
    atomic_json(STATUS, {"state": "OK", **state})
    plan_file.unlink(missing_ok=True)
    print(json.dumps(state, indent=2), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pages", type=int, default=5, help="Maximum recent and historical pages per run"
    )
    args = parser.parse_args()
    if not 1 <= args.pages <= 20:
        parser.error("pages must be between 1 and 20")
    os.environ.update(OPENBLAS_NUM_THREADS="1", OMP_NUM_THREADS="1", MKL_NUM_THREADS="1")
    with job_lock():
        try:
            refresh(args.pages)
        except Exception as error:
            atomic_json(
                STATUS,
                {
                    "state": "FAILED",
                    "failed_at": datetime.now(timezone.utc).isoformat(),
                    "error": str(error),
                    "last_success": read_json(STATE, {}).get("last_success_utc"),
                },
            )
            raise


if __name__ == "__main__":
    main()
