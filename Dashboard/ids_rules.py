"""Read-only explanations of the Suricata rules behind dashboard alerts.

Alerts store only the rule message, so rules are looked up by `msg`. Active
rules come from the file the engine image installs; retired rules are an
archive kept to explain alerts recorded under earlier rule sets. The plain
English is generated from each rule's own options, not written separately.
"""

import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULE_FILES = (
    (ROOT / "docker" / "engine" / "ot-rules.rules", "ACTIVE"),
    (ROOT / "docker" / "engine" / "retired-ot-rules.rules", "RETIRED"),
)

HEADER = re.compile(
    r"^(?P<action>alert)\s+(?P<proto>\S+)\s+(?P<src>\S+)\s+(?P<sport>\S+)\s+"
    r"(?P<dir>->|<>)\s+(?P<dst>\S+)\s+(?P<dport>\S+)\s+\((?P<body>.*)\)\s*$"
)
OPTION = re.compile(r'\s*([A-Za-z_][\w.-]*)\s*(?::\s*((?:"(?:[^"\\]|\\.)*"|[^;])*))?;')

MODBUS_FUNCTIONS = {
    1: "Read Coils",
    2: "Read Discrete Inputs",
    3: "Read Holding Registers",
    4: "Read Input Registers",
    5: "Write Single Coil",
    6: "Write Single Register",
    15: "Write Multiple Coils",
    16: "Write Multiple Registers",
}
PROTOCOLS = {
    "tcp": "TCP",
    "tcp-pkt": "TCP (per packet)",
    "udp": "UDP",
    "modbus": "Modbus/TCP (parsed by Suricata's Modbus decoder)",
}
# Suricata priority: 1 is most urgent. Rules without priority or classtype
# are logged at priority 3, as fast.log shows for the earliest rule sets.
PRIORITY_MEANING = {
    1: "most urgent level used by these rules",
    2: "activity that needs analyst review",
    3: "routine service visibility",
}

# ── Standards basis per rule group ───────────────────────────────────────────
# These are custom CAVE-OT rules, not an official ruleset. Each group cites the
# official documents it is justified against, matching
# Reports/SURICATA_WATER_TREATMENT_RULES.md. The standards set objectives
# (monitor OT traffic, baseline, tune); none prescribes CAVE-OT's ports,
# priorities or numeric thresholds.
_NIST_MONITORING = {
    "name": "NIST SP 800-82 Rev. 3",
    "clause": "§6.3.2.1 Network Monitoring",
    "use": "Recommends monitoring and baselining OT network communications.",
    "url": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-82r3.pdf#page=146",
}
_IEC_SR62 = {
    "name": "IEC 62443-3-3",
    "clause": "SR 6.2 Continuous monitoring",
    "use": "System requirement to continuously monitor the control system for security events.",
    "url": "https://webstore.iec.ch/en/publication/7033",
}
_SURICATA_MODBUS = {
    "name": "Suricata 7.0.3 documentation",
    "clause": "Modbus keyword (function codes 5, 6, 15, 16 are writes)",
    "use": "Defines how the rule identifies Modbus write requests.",
    "url": "https://docs.suricata.io/en/suricata-7.0.3/rules/modbus-keyword.html",
}
_MITRE_T0836 = {
    "name": "MITRE ATT&CK for ICS",
    "clause": "T0836 Modify Parameter",
    "use": "Adversary behaviour this alert helps an analyst investigate.",
    "url": "https://attack.mitre.org/techniques/T0836/",
}
_SURICATA_THRESHOLD = {
    "name": "Suricata 7.0.3 documentation",
    "clause": "Thresholding keywords",
    "use": "Defines the count-per-time-window alert mechanism; the numbers are project-set.",
    "url": "https://docs.suricata.io/en/suricata-7.0.3/rules/thresholding.html",
}
STANDARDS_BASIS = (
    # (first SID, last SID, group name, cited documents)
    (9000101, 9000108, "Configured service visibility", (_NIST_MONITORING, _IEC_SR62)),
    (
        9000201,
        9000204,
        "Modbus write operations",
        (_NIST_MONITORING, _IEC_SR62, _SURICATA_MODBUS, _MITRE_T0836),
    ),
    (
        9000301,
        9000315,
        "Traffic-rate thresholds (experimental)",
        (_NIST_MONITORING, _IEC_SR62, _SURICATA_THRESHOLD),
    ),
)


def standards_basis(sid):
    """Return the rule group and the official documents it is justified against."""
    try:
        sid = int(sid)
    except (TypeError, ValueError):
        return None
    for first, last, group, documents in STANDARDS_BASIS:
        if first <= sid <= last:
            return {"group": group, "documents": list(documents)}
    return None


def _options(body):
    """Split a Suricata rule body into (keyword, value) pairs, removing the quotes around text
    values.
    """
    out = []
    for key, value in OPTION.findall(body):
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        out.append((key, value))
    return out


def _ports(text):
    """Turn a rule's port field such as '[502,503]' into a list of ports; 'any' becomes an empty
    list.
    """
    return [p for p in text.strip("[]").split(",") if p] if text != "any" else []


def _describe(proto, dports, opts):
    """Plain-English conditions, one per rule option that constrains matching."""
    o = dict(opts)
    lines = []
    target = f" to port {', '.join(dports)}" if dports else ""
    lines.append(f"{PROTOCOLS.get(proto, proto.upper())} traffic{target}.")
    flow = o.get("flow", "")
    if "to_server" in flow and "established" in flow:
        lines.append("Client-to-server packets on an established connection.")
    elif "to_server" in flow:
        lines.append("Client-to-server packets, including connection attempts.")
    if "stateless" in flow:
        lines.append("Checked on every packet without connection tracking.")
    if o.get("flags") == "S":
        lines.append("Only TCP SYN packets (new connection attempts).")
    if "dsize" in o:
        lines.append(f"Packet payload size {o['dsize']} bytes (i.e. carries data).")
    if "modbus" in o:
        m = re.search(r"function\s+(\d+)", o["modbus"])
        if m:
            code = int(m.group(1))
            name = MODBUS_FUNCTIONS.get(code, "unlisted function")
            lines.append(f"Modbus function code {code} ({name}).")
    if "byte_test" in o:
        parts = [p.strip() for p in o["byte_test"].split(",")]
        if len(parts) >= 4:
            text = f"Payload byte at offset {parts[3]} {parts[1]} {parts[2]}"
            # Modbus/TCP: 7-byte MBAP header, so offset 7 is the function code.
            if parts[3] == "7" and parts[1] == "=" and parts[2].isdigit() and "502" in dports:
                name = MODBUS_FUNCTIONS.get(int(parts[2]), "unlisted function")
                text += f" (the Modbus function-code byte: {parts[2]} = {name})"
            lines.append(text + ".")
    if "threshold" in o:
        t = dict(
            p.strip().split(" ", 1) for p in o["threshold"].split(",") if " " in p.strip()
        )
        count, seconds = t.get("count"), t.get("seconds")
        who = "the same source" if t.get("track") == "by_src" else "the same destination"
        if count and seconds:
            lines.append(
                f"Alerts only after {count} such packets from {who} within {seconds} s, "
                f"then at most once per {seconds} s (threshold type {t.get('type', '?')})."
            )
    return lines


def _sentences(lines):
    """Rejoin comment lines wrapped mid-sentence."""
    text = " ".join(n for n in lines if n)
    return [p for p in re.split(r"(?<=[.)])\s+(?=[A-Z])", text) if p]


def parse(text, status):
    """Return {msg: rule} for one rules file; comments directly above a rule group are kept."""
    rules, notes, rule_set, last_comment = {}, [], None, False
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            # A comment block followed by a blank line is a file header, not
            # the rationale of the rules below it.
            if last_comment:
                notes = []
            last_comment = False
            continue
        last_comment = line.startswith("#")
        if line.startswith("# ──"):
            rule_set = line.strip("# ─").strip()
            continue
        if line.startswith("#"):
            # A comment after rules starts a new group's rationale.
            notes = [] if notes and notes[-1] is None else notes
            notes.append(line.lstrip("#").strip())
            continue
        m = HEADER.match(line)
        if not m:
            continue
        opts = _options(m.group("body"))
        o = dict(opts)
        msg = o.get("msg")
        if not msg:
            continue
        try:
            priority = int(o.get("priority", 3))
        except ValueError:
            priority = 3
        dports = _ports(m.group("dport"))
        rules[msg] = {
            "msg": msg,
            "status": status,
            "sid": o.get("sid"),
            "rev": o.get("rev"),
            "protocol": m.group("proto"),
            "ports": dports,
            "priority": priority,
            "priority_explicit": "priority" in o,
            "priority_meaning": PRIORITY_MEANING.get(priority, f"Priority {priority}"),
            "conditions": _describe(m.group("proto"), dports, opts),
            "references": [
                v.split(",", 1)[1] if v.startswith("url,") else v
                for k, v in opts
                if k == "reference"
            ],
            # The archive's comments describe the archive, not the rule.
            "notes": [] if status == "RETIRED" else _sentences(notes),
            "rule_set": rule_set,
            # Retired rules are kept only to explain old alerts; no basis claimed.
            "basis": None if status == "RETIRED" else standards_basis(o.get("sid")),
            "rule": line,
        }
        if notes and notes[-1] is not None:
            notes.append(None)  # following comments begin a new group
    return rules


_cache = {"key": None, "value": {}}


def catalog():
    """All known rules by message; active rules win over retired ones."""
    key = tuple(os.path.getmtime(p) if p.exists() else 0 for p, _ in RULE_FILES)
    if key != _cache["key"]:
        merged = {}
        for path, status in reversed(RULE_FILES):
            if path.exists():
                merged.update(parse(path.read_text(encoding="utf-8"), status))
        _cache.update(key=key, value=merged)
    return _cache["value"]
