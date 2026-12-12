"""Supervise ingestion and create encrypted backups at ten-minute intervals."""

import atexit
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STOP = threading.Event()
STATE = {"watcher": "STOPPED", "backup": "NOT_RUN"}
CHILD = None
_LOCK = threading.Lock()


def _persist():
    """Atomically expose service state without publishing credentials."""
    from common.snapshot_io import atomic_json

    atomic_json(ROOT / ".local" / "services.json", {**STATE, "updated_at": time.time()})


def watcher_loop():
    """Restart ingestion after child failure while allowing interruptible shutdown."""
    global CHILD
    while not STOP.is_set():
        try:
            with _LOCK:
                if STOP.is_set():
                    return
                CHILD = subprocess.Popen(
                    [sys.executable, str(ROOT / "Database" / "file_watcher.py")],
                    cwd=ROOT,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
            STATE["watcher"] = "RUNNING"
            _persist()
            while not STOP.wait(2) and CHILD.poll() is None:
                pass
            if not STOP.is_set():
                STATE["watcher"] = "RESTARTING"
                _persist()
                STOP.wait(5)
        except OSError:
            STATE["watcher"] = "FAILED"
            _persist()
            STOP.wait(5)


def backup_loop():
    """Attempt encrypted backups on a ten-minute project schedule and record failures."""
    from Database.backup_service import backup

    while not STOP.is_set():
        try:
            saved = backup()
            STATE.update(backup="OK", last_backup=str(saved), last_backup_at=time.time())
        except Exception as error:
            STATE.update(backup="FAILED", backup_error=type(error).__name__)
        _persist()
        STOP.wait(600)


def shutdown():
    """Stop the supervised child and persist its final state before exit."""
    STOP.set()
    with _LOCK:
        if CHILD is not None and CHILD.poll() is None:
            CHILD.terminate()
            try:
                CHILD.wait(timeout=5)
            except subprocess.TimeoutExpired:
                CHILD.kill()
        STATE["watcher"] = "STOPPED"
        _persist()


def start():
    """Start one watcher supervisor and backup worker for this dashboard process."""
    with _LOCK:
        if STATE["watcher"] != "STOPPED":
            return
        STATE["watcher"] = "STARTING"
    atexit.register(shutdown)
    threading.Thread(target=watcher_loop, daemon=True, name="caveot-watcher-supervisor").start()
    threading.Thread(target=backup_loop, daemon=True, name="caveot-backups").start()
