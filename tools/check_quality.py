"""Run repeatable source checks, then the explicitly selected regression scope."""

import argparse
import ast
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED = {
    ".git",
    ".local",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "Datasets",
    "NVD_Data",
    "model",
}


def check_python_sources():
    """Parse owned source and require an explanatory module docstring.

    AST inspection does not import maintenance scripts that may have side effects.
    Third-party packages, runtime data and environment directories are excluded.
    """
    count = 0
    for path in ROOT.rglob("*.py"):
        if any(part in EXCLUDED for part in path.relative_to(ROOT).parts):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
        if not ast.get_docstring(tree):
            raise ValueError(f"Missing module purpose: {path.relative_to(ROOT)}")
        count += 1
    print(f"Parsed {count} Python modules with purpose docstrings", flush=True)


def main():
    """Stop on the first failed check; database integration requires explicit opt-in."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--with-db", action="store_true", help="Enable disposable PostgreSQL tests")
    parser.add_argument("--skip-tests", action="store_true", help="Run source checks only")
    parser.add_argument("--report", default="Testing/reports/quality-regression.xml")
    arguments = parser.parse_args()
    check_python_sources()
    environment = dict(os.environ)
    # Domain tests bypass auth; dedicated security cases install isolated accounts.
    # This affects only child checks, not the running dashboard or saved .env.
    environment["CAVE_OT_AUTH_REQUIRED"] = "0"
    environment["CAVE_OT_TEST_DB"] = "1" if arguments.with_db else "0"
    npm = shutil.which("npm")
    if npm is None:
        raise RuntimeError("Node.js/npm is required for the owned frontend checks")
    commands = [
        [sys.executable, "-m", "ruff", "check", "."],
        [sys.executable, "-m", "ruff", "format", "--check", "."],
        [sys.executable, "-m", "djlint", "Dashboard/templates", "--check"],
        [npm, "run", "format:check"],
    ]
    if not arguments.skip_tests:
        commands.append(
            [
                sys.executable,
                "-m",
                "pytest",
                "tests",
                "-q",
                "-p",
                "no:cacheprovider",
                "--junitxml=" + arguments.report,
            ]
        )
    for command in commands:
        print("Running: " + " ".join(command), flush=True)
        subprocess.run(command, cwd=ROOT, env=environment, check=True)


if __name__ == "__main__":
    main()
