"""Generate a source index without importing scripts or inspecting ignored data."""

import ast
import subprocess
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
SUFFIXES = {".py", ".js", ".html", ".css", ".sql", ".sh", ".bat", ".yml", ".yaml"}


def describe(path):
    """Identify file responsibility and distinguish historical code from runtime."""
    name = path.relative_to(ROOT).as_posix()
    role = "Runtime / supporting configuration"
    if name.startswith(("archive/", "shared folder/")):
        role = "Historical VM reference"
    elif name.startswith(("tests/", "Testing/", "tools/")):
        role = "Verification / maintenance"
    elif name.startswith(("Model_Evaluation/", "Model_Training/", "Data_Processing/", "vm_extra/")):
        role = "Offline preparation / experiment"
    elif name.startswith(("monitoring/", "vulnerability_matching/", "risk_scoring/", "attack_paths/")):
        role = "Monitoring engine feature (" + name.split("/")[0] + ")"
    elif name.startswith("common/"):
        role = "Shared helper"
    if path.suffix == ".py":
        module = ast.parse(path.read_text(encoding="utf-8-sig"))
        purpose = (ast.get_docstring(module) or "Purpose needs review").strip().splitlines()[0]
    elif name.startswith("Dashboard/templates/"):
        purpose = (
            f"{path.stem.replace('_', ' ').capitalize()} markup; page behavior is in static/pages."
        )
    elif name.startswith("Dashboard/static/pages/"):
        purpose = f"{path.stem.replace('_', ' ').capitalize()} behavior; loaded after shared page helpers."
    elif name.startswith("Dashboard/static/") and ("bootstrap" in name or "chart.min" in name):
        purpose = "Vendor distribution; upstream formatting and license notices preserved."
    elif path.suffix == ".sql":
        purpose = "PostgreSQL schema or migration; review before manual execution."
    else:
        purpose = "Supporting presentation, verification or platform configuration."
    return role, purpose


def main():
    """Index only maintained non-ignored source and configuration files."""
    listed = subprocess.check_output(
        ["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=ROOT
    )
    files = sorted({Path(name) for name in listed.decode().split("\0") if name})
    lines = [
        "# Source index",
        "",
        "Regenerate with `python tools/build_source_index.py`.",
        "Historical scripts and offline experiments are not current runtime entry points.",
        "See `CODE_QUALITY.md` for contracts and the recommended code walkthrough.",
        "",
        "| Source | Role | Responsibility |",
        "| --- | --- | --- |",
    ]
    count = 0
    for relative in files:
        path = ROOT / relative
        if path.suffix.lower() not in SUFFIXES or not path.is_file():
            continue
        role, purpose = describe(path)
        name = relative.as_posix()
        purpose = purpose.replace("|", "\\|")
        lines.append(f"| [{name}](../{quote(name)}) | {role} | {purpose} |")
        count += 1
    (ROOT / "docs/SOURCE_INDEX.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Indexed {count} maintained source/configuration files")


if __name__ == "__main__":
    main()
