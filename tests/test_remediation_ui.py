"""Regression coverage for remediation ui."""

import shutil
import subprocess
from pathlib import Path

import pytest


def test_review_decision_payload():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is required")
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [
            node,
            str(root / "tests/ui/test_remediation_workflow.js"),
            str(root / "Dashboard/templates/remediation.html"),
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
