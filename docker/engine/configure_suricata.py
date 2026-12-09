"""Enable the installed Modbus parser on the simulated plant's service ports."""

from pathlib import Path
import re
import sys


def configure(path):
    path = Path(path)
    original = path.read_text(encoding="utf-8")
    pattern = r"(?ms)^    modbus:\n.*?(?=^    [A-Za-z][\w-]*:\n|\Z)"
    match = re.search(pattern, original)
    if not match:
        raise ValueError("Suricata configuration has no Modbus section")
    block = match.group()
    block, enabled = re.subn(r"(?m)^      enabled:.*$", "      enabled: yes", block, count=1)
    block, ports = re.subn(r"(?m)^        dp:.*$", "        dp: 502,5020,5031,5032", block, count=1)
    if enabled != 1 or ports != 1:
        raise ValueError("Unexpected Modbus configuration structure")
    path.write_text(original[:match.start()] + block + original[match.end():], encoding="utf-8")


if __name__ == "__main__":
    configure(sys.argv[1])
