"""Hold an OS lock for the lifetime of the dashboard process."""

import os
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def single_dashboard():
    """Hold a lock file while the dashboard runs so a second copy cannot start and fight over the
    same port and background jobs.
    """
    path = Path(__file__).resolve().parents[1] / ".local" / "dashboard.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as handle:
        handle.seek(0)
        handle.write(b"0")
        handle.flush()
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise RuntimeError("Another CAVE-OT dashboard is already running") from None
        yield
