"""Run the same Compose project through native Docker or installed WSL Docker."""

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]  # project root (this file is in monitoring/)
import sys

# Running this file directly (python monitoring/docker_backend.py) puts only its own folder on the
# import path, so add the project root to reach the other feature folders.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.pipeline_paths import load_environment

load_environment(ROOT / ".env")
KEEPER_FILE = ROOT / "docker" / "shared" / "wsl-keeper.json"
KEEPER_TOKEN = hashlib.sha256(str(ROOT).encode()).hexdigest()[:24]


def keeper_alive():
    """Return True if the background WSL 'keeper' process (which stops WSL shutting down while the
    scan runs) is still alive.
    """
    if os.name != "nt" or not KEEPER_FILE.exists():
        return False
    try:
        value = json.loads(KEEPER_FILE.read_text())
        pid = value["pid"]
        if isinstance(pid, bool) or not isinstance(pid, int) or pid < 1:
            return False
        script = f"Get-CimInstance Win32_Process -Filter 'ProcessId={pid}' | Select-Object Name,CommandLine | ConvertTo-Json -Compress"
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True,
            text=True,
            timeout=10,
        )
        process = json.loads(result.stdout)
        return process["Name"].lower() == "wsl.exe" and "CAVE_OT_KEEPER_ID=" + KEEPER_TOKEN in (
            process.get("CommandLine") or ""
        )
    except (ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
        return False


def ensure_keeper(distro):
    """Start the WSL keeper process if it is not already running, and record its process ID so it
    can be stopped later.
    """
    if keeper_alive():
        return
    process = subprocess.Popen(
        [
            "wsl",
            "-d",
            distro,
            "--exec",
            "env",
            "CAVE_OT_KEEPER_ID=" + KEEPER_TOKEN,
            "sleep",
            "infinity",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    KEEPER_FILE.parent.mkdir(parents=True, exist_ok=True)
    from common.snapshot_io import atomic_json

    atomic_json(KEEPER_FILE, {"pid": process.pid, "distro": distro, "project_token": KEEPER_TOKEN})


def release_keeper():
    """Stop the WSL keeper process once the Docker stack has been shut down."""
    if keeper_alive():
        pid = json.loads(KEEPER_FILE.read_text())["pid"]
        subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, timeout=10)
        KEEPER_FILE.unlink(missing_ok=True)


def settings():
    """Read which container engine to use (Docker Desktop 'native' or Docker inside 'wsl') and the
    WSL distribution name, from the environment or docker/backend.json.
    """
    config = {}
    path = ROOT / "docker" / "backend.json"
    if path.exists():
        config = json.loads(path.read_text(encoding="utf-8"))
    backend = os.environ.get("CAVE_OT_DOCKER_BACKEND", config.get("backend", "native"))
    distro = os.environ.get("CAVE_OT_WSL_DISTRO", config.get("distro", "Ubuntu"))
    if backend not in ("native", "wsl"):
        raise ValueError("Unsupported container backend")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", distro):
        raise ValueError("Invalid WSL distribution name")
    return backend, distro


def command(*args):
    """Build the full command line for a docker call, translating Windows paths and forwarding
    settings when Docker runs inside WSL.
    """
    backend, distro = settings()
    args = list(args)
    env_file = ROOT / ".env"
    if backend == "wsl" and os.name == "nt":
        drive = ROOT.drive.rstrip(":").lower()
        if not re.fullmatch("[a-z]", drive):
            raise ValueError("WSL backend requires a local drive project path")
        directory = "/mnt/" + drive + str(ROOT / "docker")[2:].replace("\\", "/")
        if args and args[0] == "compose" and env_file.is_file():
            mapped = "/mnt/" + drive + str(env_file)[2:].replace("\\", "/")
            args[1:1] = ["--env-file", mapped]
        forwarded = [
            key + "=" + os.environ[key]
            for key in (
                "CAVE_OT_ALERT_WINDOW_SECONDS",
                "CAVE_OT_CVSS_CR",
                "CAVE_OT_CVSS_IR",
                "CAVE_OT_CVSS_AR",
            )
            if key in os.environ
        ]
        prefix = ["env", *forwarded] if forwarded else []
        return ["wsl", "-d", distro, "--cd", directory, "--", *prefix, "docker", *args]
    if args and args[0] == "compose" and env_file.is_file():
        args[1:1] = ["--env-file", str(env_file)]
    return ["docker", *args]


def prepare():
    """Make sure the container engine is running before a docker command is sent (starts the Docker
    service inside WSL when that backend is used).
    """
    backend, distro = settings()
    if backend == "wsl" and os.name == "nt":
        ensure_keeper(distro)
        result = subprocess.run(
            ["wsl", "-d", distro, "-u", "root", "--", "service", "docker", "start"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode:
            raise RuntimeError("Unable to start the installed container engine")


def main():
    """Command-line entry point: run a docker command from the docker/ folder, e.g. 'python
    monitoring/docker_backend.py compose up -d --build'.
    """
    import sys

    if not sys.argv[1:]:
        raise SystemExit("Usage: python monitoring/docker_backend.py compose up -d --build")
    prepare()
    result = subprocess.run(command(*sys.argv[1:]), cwd=ROOT / "docker")
    if sys.argv[1:3] == ["compose", "down"] and result.returncode == 0:
        release_keeper()
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
