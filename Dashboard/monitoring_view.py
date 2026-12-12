"""Read-only monitoring presentation; saved observations are not current status."""

import subprocess
import time

from monitoring.docker_backend import command

_cached = False
_expires = 0.0


def scan_running():
    """Return True if the monitoring engine container is running. The answer is cached for a few
    seconds so page refreshes do not call Docker every time.
    """
    global _cached, _expires
    if time.monotonic() < _expires:
        return _cached
    try:
        result = subprocess.run(
            command(
                "ps",
                "--filter",
                "name=caveot-engine",
                "--filter",
                "status=running",
                "--format",
                "{{.Names}}",
            ),
            capture_output=True,
            text=True,
            timeout=5,
        )
        _cached = result.returncode == 0 and "caveot-engine" in result.stdout.splitlines()
    except (OSError, subprocess.TimeoutExpired):
        _cached = False
    _expires = time.monotonic() + 3
    return _cached


def asset_view(asset, running):
    """Prepare a device for display: when monitoring is stopped its status shows 'Not monitored'
    instead of a stale ONLINE/OFFLINE value.
    """
    result = dict(asset)
    result["last_observed_status"] = result.get("status")
    if not running:
        result["status"] = "NOT_MONITORED"
        result["status_label"] = "Not monitored"
        result["status_reason"] = (
            "Scanning is stopped. Last-seen information belongs to a saved scan."
        )
    elif not result.get("observed_recently", False):
        result["status"] = "INACTIVE"
        result["status_label"] = "Non-active"
        result["status_reason"] = "No recent observation in the current monitoring window."
    else:
        result["status_label"] = (
            "Active" if result.get("status") == "ACTIVE" else "Non-active"
        )
    return result
