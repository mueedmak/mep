"""Rule explanations shown in the alert signature popup."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Dashboard"))

import ids_rules  # noqa: E402


def test_modbus_write_rule_is_explained_from_its_options():
    rules = ids_rules.parse(
        "# Function codes 5/6 write one coil/register.\n"
        'alert modbus any any -> any [502,5020] (msg:"Write seen"; '
        "flow:to_server,established; modbus:function 6; priority:2; "
        "reference:url,attack.mitre.org/techniques/T0836/; sid:9000202; rev:1;)\n",
        "ACTIVE",
    )
    rule = rules["Write seen"]
    assert rule["sid"] == "9000202" and rule["priority"] == 2
    assert rule["ports"] == ["502", "5020"]
    assert "Modbus function code 6 (Write Single Register)." in rule["conditions"]
    assert rule["notes"] == ["Function codes 5/6 write one coil/register."]
    assert rule["references"] == ["attack.mitre.org/techniques/T0836/"]


def test_threshold_and_default_priority():
    rule = ids_rules.parse(
        'alert tcp any any -> any 502 (msg:"Burst"; flags:S; '
        "threshold:type both,track by_src,count 30,seconds 5; sid:1; rev:1;)",
        "RETIRED",
    )["Burst"]
    assert rule["priority"] == 3 and not rule["priority_explicit"]
    assert any("30 such packets from the same source within 5 s" in c for c in rule["conditions"])
    assert rule["notes"] == []


def test_comment_group_does_not_leak_into_next_group():
    rules = ids_rules.parse(
        "# Group A\n"
        'alert udp any any -> any 1 (msg:"A"; sid:1; rev:1;)\n'
        "# Group B\n"
        'alert udp any any -> any 2 (msg:"B"; sid:2; rev:1;)\n',
        "ACTIVE",
    )
    assert rules["A"]["notes"] == ["Group A"]
    assert rules["B"]["notes"] == ["Group B"]


def test_file_header_separated_by_blank_line_is_not_a_rule_note():
    rules = ids_rules.parse(
        "# File header\n\n" 'alert udp any any -> any 1 (msg:"A"; sid:1; rev:1;)\n',
        "ACTIVE",
    )
    assert rules["A"]["notes"] == []


def test_wrapped_comment_lines_are_rejoined():
    rules = ids_rules.parse(
        "# These identify writes; impact\n# cannot be determined here.\n"
        'alert udp any any -> any 1 (msg:"A"; sid:1; rev:1;)\n',
        "ACTIVE",
    )
    assert rules["A"]["notes"] == ["These identify writes; impact cannot be determined here."]


def test_catalog_covers_active_and_retired_rule_files():
    catalog = ids_rules.catalog()
    assert catalog["CAVE-OT Plant Modbus service traffic observed"]["status"] == "ACTIVE"
    assert catalog["WASA Modbus Dosing Pump Write Attempt"]["status"] == "RETIRED"
