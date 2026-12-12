"""Conformance and property tests for the standards-only priority method."""

import itertools
import json
import random

import pytest

from risk_scoring import ssvc
from risk_scoring.cvss31 import calculate
from risk_scoring.standards_priority import (
    FIPS199_TO_REQUIREMENT,
    PROFILE_FILE,
    assess,
    load_profile,
    priority_key,
    rank,
    requirements_from_fips199,
    validate_asset_profile,
)
from common.pipeline_paths import ENGINE_FOLDER

# ── 1. Conformance: CISA SSVC Guide (Nov 2022) ─────────────────────────────

# Table 9 as printed in the guide, rows 1-36 in order (independent copy).
GUIDE_TABLE_9 = [
    "Track", "Track", "Track", "Track", "Track", "Track*",
    "Track", "Track", "Attend", "Track", "Track", "Attend",
    "Track", "Track", "Track*", "Track", "Track*", "Attend",
    "Track", "Track", "Attend", "Track", "Track*", "Attend",
    "Track", "Track", "Attend", "Track", "Attend", "Act",
    "Attend", "Attend", "Act", "Attend", "Act", "Act",
]


def test_table_9_has_all_36_rows_in_guide_order():
    rows = list(itertools.product(ssvc.EXPLOITATION, ssvc.AUTOMATABLE, ssvc.TECHNICAL_IMPACT, ssvc.MISSION_WELL_BEING))
    assert len(rows) == len(ssvc.TABLE_9) == 36
    assert [ssvc.decide(*row) for row in rows] == GUIDE_TABLE_9


def test_table_8_matches_guide():
    expected = {"minimal": ["low", "medium", "high"], "support": ["medium", "medium", "high"], "essential": ["high"] * 3}
    for mission, row in expected.items():
        assert [ssvc.mission_well_being(mission, wb) for wb in ssvc.WELL_BEING] == row


def test_decisions_have_guide_timelines():
    assert set(ssvc.TIMELINE) == set(ssvc.DECISIONS)
    assert "as soon as possible" in ssvc.TIMELINE["Act"]


def test_ssvc_tree_is_monotone():
    """Raising any decision point never lowers the decision (checked on the official table)."""
    axes = [ssvc.EXPLOITATION, ssvc.AUTOMATABLE, ssvc.TECHNICAL_IMPACT, ssvc.MISSION_WELL_BEING]
    for row in itertools.product(*axes):
        for i, axis in enumerate(axes):
            position = axis.index(row[i])
            if position + 1 < len(axis):
                higher = list(row)
                higher[i] = axis[position + 1]
                assert ssvc.decision_rank(ssvc.decide(*higher)) >= ssvc.decision_rank(ssvc.decide(*row)), (row, higher)


def test_invalid_decision_points_are_rejected():
    with pytest.raises(ValueError):
        ssvc.decide("unknown", "no", "partial", "low")
    with pytest.raises(ValueError):
        ssvc.mission_well_being("critical", "minimal")


# ── 2. Decision-point derivations ──────────────────────────────────────────

M = lambda vector: dict(item.split(":") for item in vector.split("/"))  # noqa: E731


@pytest.mark.parametrize(
    "vector,expected",
    [
        ("AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H", "yes"),
        ("AV:N/AC:L/PR:L/UI:N/C:H/I:H/A:H", "no"),  # authentication barrier
        ("AV:A/AC:L/PR:N/UI:N/C:H/I:H/A:H", "no"),  # not network-reachable
        ("AV:N/AC:L/PR:N/UI:R/C:H/I:H/A:H", "no"),  # human interaction
        ("AV:N/AC:H/PR:N/UI:N/C:H/I:H/A:H", "no"),  # high complexity
    ],
)
def test_automatable_from_cvss_barriers(vector, expected):
    assert ssvc.derive_automatable(M(vector))[0] == expected


def test_automatable_defaults_to_yes_without_vector():
    assert ssvc.derive_automatable(None)[0] == "yes"


@pytest.mark.parametrize(
    "impacts,expected",
    [("C:H/I:H/A:H", "total"), ("C:H/I:N/A:N", "total"), ("C:N/I:H/A:N", "total"),
     ("C:N/I:N/A:H", "partial"), ("C:L/I:L/A:L", "partial")],
)
def test_technical_impact(impacts, expected):
    # DoS-only (A:H) is Partial: CISA SSVC Table 3.
    assert ssvc.derive_technical_impact(M(impacts))[0] == expected


@pytest.mark.parametrize(
    "kev,e,epss,expected",
    [
        (True, "U", 0.0, "active"),     # KEV wins
        (False, "U", 0.95, "active"),   # EPSS >= 0.90
        (False, "U", 0.80, "poc"),      # 0.75-0.90 raises one step
        (False, "P", 0.80, "active"),
        (False, "P", 0.60, "active"),   # 0.55-0.75 with PoC
        (False, "U", 0.60, "none"),     # 0.55-0.75 without PoC: unchanged
        (False, "U", 0.10, "none"),
        (False, "X", 0.10, "poc"),      # Not Defined = High (CVSS v3.1 Table 9)
    ],
)
def test_exploitation_rules(kev, e, epss, expected):
    assert ssvc.derive_exploitation({"E": e}, kev, epss)[0] == expected


def test_exploitation_is_monotone_in_epss_and_kev():
    order = ssvc.EXPLOITATION.index
    for e in "UPFHX":
        values = [order(ssvc.derive_exploitation({"E": e}, False, p / 100)[0]) for p in range(101)]
        assert values == sorted(values)
        assert all(order(ssvc.derive_exploitation({"E": e}, True, p / 100)[0]) == 2 for p in range(101))


# ── 3. FIPS 199 -> CVSS Environmental ──────────────────────────────────────

def test_fips199_levels_map_to_cvss_requirements():
    assert FIPS199_TO_REQUIREMENT == {"LOW": "L", "MODERATE": "M", "HIGH": "H"}
    assert requirements_from_fips199({"C": "LOW", "I": "HIGH", "A": "MODERATE"}) == {"CR": "L", "IR": "H", "AR": "M"}


def test_dosing_pump_dos_example_hand_calculation():
    # A:H only, AR:H -> MISS = min(1-(1-0.56*1.5), 0.915) = 0.84;
    # 6.42*0.84 + 8.22*0.85*0.77*0.85*0.85 = 9.28 -> Roundup 9.3
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
    assert calculate(vector, {"CR": "L", "IR": "H", "AR": "H"})["environmental"] == 9.3
    assert calculate(vector, {"CR": "L", "IR": "L", "AR": "L"})["environmental"] == 5.7


def test_environmental_score_is_monotone_in_fips199_levels():
    rng = random.Random(7)
    levels = ["LOW", "MODERATE", "HIGH"]
    for _ in range(400):
        base = "CVSS:3.1/AV:{}/AC:{}/PR:{}/UI:{}/S:{}/C:{}/I:{}/A:{}".format(
            *(rng.choice(v) for v in ("NALP", "LH", "NLH", "NR", "UC", "NLH", "NLH", "NLH"))
        )
        fips = {k: rng.choice(levels) for k in "CIA"}
        before = calculate(base, requirements_from_fips199(fips))["environmental"]
        for k in "CIA":
            if fips[k] != "HIGH":
                raised = dict(fips, **{k: levels[levels.index(fips[k]) + 1]})
                assert calculate(base, requirements_from_fips199(raised))["environmental"] >= before


# ── 4. Device profiles ─────────────────────────────────────────────────────

def test_every_configured_asset_has_a_valid_reasoned_profile():
    profile = load_profile()
    with open(f"{ENGINE_FOLDER}/assets.json", encoding="utf-8") as handle:
        configured = {a.get("device_type") for a in json.load(handle) if a.get("device_type")}
    assert configured <= set(profile["assets"]), configured - set(profile["assets"])


def test_scada_profile_uses_sp800_82r3_worked_example():
    assert load_profile()["assets"]["SCADA_Server"]["fips199"] == {"C": "LOW", "I": "HIGH", "A": "HIGH"}


@pytest.mark.parametrize(
    "broken",
    [
        {"fips199": {"C": "NA", "I": "HIGH", "A": "HIGH"}},  # NA not allowed for a system
        {"fips199": {"C": "LOW", "I": "HIGH"}},
        {"mission_prevalence": "critical"},
        {"reason": "  "},
    ],
)
def test_invalid_profiles_are_rejected(broken):
    asset = dict(load_profile()["assets"]["Dosing_Pump_PLC"], **broken)
    with pytest.raises(ValueError):
        validate_asset_profile(asset)


def test_profile_file_is_valid_json():
    with open(PROFILE_FILE, encoding="utf-8") as handle:
        assert json.load(handle)["assets"]


# ── 5. Whole method: ordering properties ───────────────────────────────────

PROFILE = load_profile()["assets"]


def finding(device, vector, epss=0.0, kev=False, alerts=0, anomaly=False, cve="CVE-0000-0001", cvss=7.0):
    return assess(
        {"cve_id": cve, "cvss": cvss, "cvss_vector": vector, "epss": epss, "kev": kev},
        PROFILE[device], ids_indicator_alerts=alerts, anomaly_confirmed=anomaly, device=device,
    )


def test_live_examples():
    turbidity = finding("Turbidity_Sensor_PLC", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 0.01872)
    assert (turbidity["decision"], turbidity["severity"]) == ("Track*", 9.8)
    eng_ws = finding("Engineering_WS", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 0.7383, kev=True)
    assert eng_ws["decision"] == "Attend" and eng_ws["ssvc"]["automatable"] == "no"
    dosing = finding("Dosing_Pump_PLC", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 0.02084)
    assert (dosing["decision"], dosing["severity"]) == ("Attend", 9.3)


def test_incident_indicator_orders_within_the_same_decision_only():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    quiet = finding("Turbidity_Sensor_PLC", vector, cve="CVE-A")
    alerted = finding("Turbidity_Sensor_PLC", vector, alerts=3, cve="CVE-B")
    assert alerted["decision"] == quiet["decision"]
    assert rank([quiet, alerted])[0] is alerted
    act = finding("Dosing_Pump_PLC", vector, kev=True, cve="CVE-C")
    assert act["decision"] == "Act"
    assert rank([alerted, act])[0] is act  # indicators never outrank a higher SSVC decision


def test_order_is_a_strict_total_order_and_deterministic():
    rng = random.Random(11)
    devices = list(PROFILE)
    results = [
        finding(
            rng.choice(devices),
            "CVSS:3.1/AV:{}/AC:{}/PR:{}/UI:{}/S:{}/C:{}/I:{}/A:{}".format(
                *(rng.choice(v) for v in ("NALP", "LH", "NLH", "NR", "UC", "NLH", "NLH", "NLH"))
            ),
            epss=rng.random(), kev=rng.random() < 0.1, alerts=rng.choice([0, 0, 2]),
            anomaly=rng.random() < 0.1, cve=f"CVE-2000-{i:04d}",
        )
        for i in range(300)
    ]
    keys = [priority_key(r) for r in results]
    assert len(set(keys)) == len(keys)  # antisymmetric: no two findings tie
    ordered = rank(results)
    assert rank(list(reversed(results))) == ordered  # independent of input order
    for a, b in zip(ordered, ordered[1:]):
        assert priority_key(a) < priority_key(b)  # transitive chain


def test_missing_vector_is_handled_conservatively_and_labelled():
    result = finding("Historian", None, cvss=6.1)
    assert result["severity"] == 6.1
    assert result["ssvc"]["automatable"] == "yes" and result["ssvc"]["technical_impact"] == "total"
    assert "assumed" in result["ssvc"]["automatable_basis"]


def test_v30_vector_feeds_ssvc_but_keeps_reported_score():
    result = finding("Historian", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", cvss=7.5)
    assert result["severity"] == 7.5 and result["cvss_vector_effective"] is None
    assert result["ssvc"]["technical_impact"] == "partial"


@pytest.mark.parametrize("bad", [{"epss": 1.5}, {"cvss": -1}, {"kev": "yes"}])
def test_invalid_inputs_are_rejected(bad):
    cve = dict({"cve_id": "X", "cvss": 5, "cvss_vector": None, "epss": 0.1, "kev": False}, **bad)
    with pytest.raises(ValueError):
        assess(cve, PROFILE["Historian"])


# ── 6. NVD exploit tags and dashboard integration ──────────────────────────

from risk_scoring.standards_priority import assess_finding, sort_rows  # noqa: E402

EXPLOIT_REF = [{"url": "https://www.exploit-db.com/x", "tags": ["Exploit", "Third Party Advisory"]}]
ADVISORY_REF = [{"url": "https://vendor.example/advisory", "tags": ["Vendor Advisory"]}]
UNTAGGED_REF = [{"url": "https://vendor.example/advisory"}]


@pytest.mark.parametrize(
    "refs,expected",
    [(EXPLOIT_REF, "poc"), (ADVISORY_REF, "none"), (UNTAGGED_REF, "poc"), (None, "poc")],
)
def test_nvd_exploit_tags_drive_exploitation(refs, expected):
    assert ssvc.derive_exploitation({"E": "X"}, False, 0.01, refs)[0] == expected


def test_cvss_e_outranks_nvd_tags_and_kev_outranks_both():
    assert ssvc.derive_exploitation({"E": "U"}, False, 0.01, EXPLOIT_REF)[0] == "none"
    assert ssvc.derive_exploitation({"E": "X"}, True, 0.01, ADVISORY_REF)[0] == "active"
    # EPSS rules still apply on top of NVD evidence.
    assert ssvc.derive_exploitation({"E": "X"}, False, 0.95, ADVISORY_REF)[0] == "active"
    assert ssvc.derive_exploitation({"E": "X"}, False, 0.60, EXPLOIT_REF)[0] == "active"


def row(device="Dosing_Pump_PLC", cve="CVE-2019-6813", **extra):
    base = {
        "device_type": device, "cve_id": cve, "cvss": 7.5, "epss": 0.02, "kev": False,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "nvd_references": ADVISORY_REF,
    }
    return dict(base, **extra)


def test_dashboard_row_assessment_and_unknown_device():
    result = assess_finding(row())
    assert result["status"] == "ASSESSED" and result["decision"] == "Attend" and result["severity"] == 9.3
    assert result["fips199"] == PROFILE["Dosing_Pump_PLC"]["fips199"] and result["profile_reason"]
    unknown = assess_finding(row(device="New_Unrated_Device"))
    assert unknown["status"] == "NEEDS_RATING" and unknown["decision"] is None


def test_live_ids_and_anomaly_become_indicators():
    quiet = assess_finding(row())
    alerted = assess_finding(row(ids_contribution=0.3))
    anomalous = assess_finding(row(is_anomalous=True))
    assert not quiet["incident_indicator"]
    assert alerted["incident_indicator"] and anomalous["incident_indicator"]
    assert assess_finding(row(ids_contribution=0))["incident_indicator"] is False


def test_sort_rows_puts_unrated_last_and_follows_priority_key():
    rows = [
        {"cve_id": "A", "standards": assess_finding(row(device="Ventilation_Controller", cve="A"))},
        {"cve_id": "B", "standards": assess_finding(row(device="New_Unrated_Device", cve="B"))},
        {"cve_id": "C", "standards": assess_finding(row(cve="C"))},
    ]
    assert [r["cve_id"] for r in sort_rows(rows)] == ["C", "A", "B"]
