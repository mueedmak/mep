"""Compare policy/applicability refactors with a preserved source snapshot.

These synthetic checks measure behavior preservation, not field accuracy.
The baseline modules are loaded under distinct names; no server is started.
"""

import argparse
import hashlib
import importlib.util
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vulnerability_matching import cve_applicability
from Policy_Compliance import policy_engine


def load_baseline(path, name):
    """Load an explicitly selected local snapshot without replacing live modules."""
    specification = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def verify(baseline_root, cases=1000):
    """Compare seeded combinations including missing, invalid and boundary facts."""
    baseline_root = baseline_root.resolve()
    previous_policy = load_baseline(
        baseline_root / "Policy_Compliance/policy_engine.py", "old_policy"
    )
    previous_applicability = load_baseline(
        baseline_root / "cve_applicability.py", "old_applicability"
    )
    generator = random.Random(20261204)
    for case_index in range(cases):
        asset = {
            "ip": "192.0.2.10",
            "port": generator.choice([502, 443, 102]),
            "vendor": "Siemens",
            "product": generator.choice(["S7-300", "S7-1200"]),
            "firmware": generator.choice(["2.9", "3.0", "3.2", "3.3", "unknown", ""]),
            "zone": generator.choice(["OT", "IT", "DMZ", "SCADA_Zone", "Unknown", None]),
            "device_type": "PLC",
            "criticality": generator.choice([0, 0.5, 0.9, 1]),
            "service": generator.choice(["Modbus", "HTTPS", "HTTP", "Unknown", None]),
            "encrypted": generator.choice([True, False, None]),
            "days_since_patch": generator.choice([None, 0, 35, 36, 100]),
            "firmware_eol": generator.choice([True, False, None]),
            "cve_assessment_complete": generator.choice([True, False]),
            "identity_verified": generator.choice([True, False]),
            "firmware_verified": generator.choice([True, False]),
        }
        cves = [
            {
                "cve_id": "CVE-2020-1234",
                "cvss": generator.choice([None, 0, 6.9, 7, 10]),
                "applicability": generator.choice(["CONFIRMED", "POTENTIAL", "UNKNOWN"]),
            }
        ]
        rules = [dict(rule) for rule in policy_engine.DEFAULT_RULES]
        if case_index % 3 == 0:
            rules += [{"rule_name": "Unsupported fixture rule"}]
        if case_index % 5 == 0:
            rules[5]["days_since_patch_threshold"] = "invalid"
        assert previous_policy.evaluate(asset, cves, rules) == policy_engine.evaluate(
            asset, cves, rules
        ), f"Policy output changed for synthetic case {case_index}"
        record = {
            "vendor": "Siemens",
            "product": "S7-300",
            "version_start": "3.0",
            "version_end": "3.3",
            "cpe_matches": [
                {
                    "vendor": "Siemens",
                    "product": "S7-300",
                    "vulnerable": True,
                    "simple_configuration": generator.choice([True, False]),
                    "version": "*",
                    generator.choice(["versionStartIncluding", "versionStartExcluding"]): "3.0",
                    generator.choice(["versionEndIncluding", "versionEndExcluding"]): "3.3",
                }
            ],
        }
        if case_index % 4 == 0:
            record.pop("cpe_matches")
        elif case_index % 7 == 0:
            record["cpe_matches"] = "invalid JSON"
        assert previous_applicability.evaluate(asset, record) == cve_applicability.evaluate(
            asset, record
        ), f"Applicability output changed for synthetic case {case_index}"
    files = ("Policy_Compliance/policy_engine.py", "cve_applicability.py")
    return {
        "scope": "Synthetic behavior preservation only; not independent accuracy validation",
        "seed": 20261204,
        "policy_cases": cases,
        "applicability_cases": cases,
        "mismatches": 0,
        "source_hashes": {
            name: {
                "before": hashlib.sha256((baseline_root / name).read_bytes()).hexdigest(),
                "after": hashlib.sha256((ROOT / name).read_bytes()).hexdigest(),
            }
            for name in files
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-root", type=Path, required=True)
    parser.add_argument(
        "--report", type=Path, default=ROOT / "Testing/reports/refactor-equivalence.json"
    )
    arguments = parser.parse_args()
    result = verify(arguments.baseline_root)
    arguments.report.parent.mkdir(parents=True, exist_ok=True)
    arguments.report.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {key: value for key, value in result.items() if key != "source_hashes"}, indent=2
        )
    )
