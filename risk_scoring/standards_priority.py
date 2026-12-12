"""Standards-only vulnerability priority (CAVE-OT "standards profile").

An experimental alternative to contextual_risk.score_details. It is not
called by the live pipeline. It adds no project weights: each input comes from
a published standard or framework, and findings are ordered
lexicographically rather than by a weighted sum.

    1. CISA SSVC decision (Act > Attend > Track* > Track)          - ssvc.py
         Exploitation  <- CISA KEV, CVSS E, NVD "Exploit" tags, EPSS (CERT/CC DT_EXP)
         Automatable   <- CVSS AV/AC/PR/UI (CISA SSVC Table 4 barriers)
         Tech. impact  <- CVSS C/I (CISA SSVC Table 3)
         Mission & WB  <- device profile (CISA SSVC Tables 5, 6, 8)
    2. Incident indicator present (NIST SP 800-61r2 Sec. 3.2.2)
         a priority-1/2 IDS alert or a confirmed traffic anomaly on the device
    3. CVSS v3.1 Environmental score (FIRST), with CR/IR/AR set from the
       device's FIPS 199 security categorization
    4. EPSS probability (FIRST; CERT/CC: raw EPSS as a secondary sort key
       within an SSVC outcome)
    5. CVE id then device, only to make the order total and deterministic

Sorting by the tuple from priority_key() gives a strict total order. No
weights are involved.
"""

import json
import os

from common.validation import number
from risk_scoring import ssvc
from risk_scoring.cvss31 import calculate, parse

VERSION = "cave-ot-standards-1"
PROFILE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "standards_profile.json")

# FIPS 199 impact level -> CVSS v3.1 Security Requirement. CVSS v3.1 Table 12
# defines CR/IR/AR Low/Medium/High as a "limited" / "serious" / "catastrophic"
# adverse effect, which are FIPS 199's LOW / MODERATE / HIGH definitions.
FIPS199_TO_REQUIREMENT = {"LOW": "L", "MODERATE": "M", "HIGH": "H"}


def load_profile(path=PROFILE_FILE):
    with open(path, encoding="utf-8") as handle:
        profile = json.load(handle)
    for name, asset in profile["assets"].items():
        validate_asset_profile(asset, name)
    return profile


def validate_asset_profile(asset, name="asset"):
    fips = asset.get("fips199")
    if not isinstance(fips, dict) or set(fips) != {"C", "I", "A"}:
        raise ValueError(f"{name}: fips199 needs exactly C, I and A")
    for key, level in fips.items():
        # FIPS 199: NOT APPLICABLE cannot be assigned at the system level.
        if level not in FIPS199_TO_REQUIREMENT:
            raise ValueError(f"{name}: FIPS 199 {key} must be LOW, MODERATE or HIGH")
    ssvc.mission_well_being(asset.get("mission_prevalence"), asset.get("public_well_being"))
    if not str(asset.get("reason", "")).strip():
        raise ValueError(f"{name}: every categorization needs a written reason")
    return asset


def requirements_from_fips199(fips):
    return {
        cvss_key: FIPS199_TO_REQUIREMENT[fips[fips_key]]
        for cvss_key, fips_key in (("CR", "C"), ("IR", "I"), ("AR", "A"))
    }


def _metrics(vector):
    """Return (metrics, version) for a v3.1 or v3.0 vector, or (None, None).

    v3.0 and v3.1 share the metric grammar, so a v3.0 vector's metrics are
    read with the v3.1 parser for the SSVC decision points only.
    """
    if not isinstance(vector, str):
        return None, None
    for prefix, version in (("CVSS:3.1/", "3.1"), ("CVSS:3.0/", "3.0")):
        if vector.startswith(prefix):
            try:
                return parse("CVSS:3.1/" + vector[len(prefix):]), version
            except ValueError:
                return None, None
    return None, None


def assess(cve, asset, *, ids_indicator_alerts=0, anomaly_confirmed=False, device=None):
    """Assess one (device, CVE) finding.

    cve: {"cve_id", "cvss" (reported score), "cvss_vector", "epss", "kev",
          optional "references" (NVD reference objects with tags)}
    asset: a validated standards_profile asset entry
    ids_indicator_alerts: priority-1/2 IDS alerts for this device in the current window
    anomaly_confirmed: the anomaly detector's confirmed flag for this device
    """
    validate_asset_profile(asset)
    reported = number(cve.get("cvss", 0), "cvss", 0, 10)
    epss = number(cve.get("epss", 0), "epss", 0, 1)
    alerts = number(ids_indicator_alerts, "ids_indicator_alerts", 0, 1e12)
    kev = cve.get("kev", False)
    if kev not in (False, True, 0, 1):
        raise ValueError("kev must be boolean")
    if anomaly_confirmed not in (False, True, 0, 1):
        raise ValueError("anomaly_confirmed must be boolean")

    metrics, version = _metrics(cve.get("cvss_vector"))
    requirements = requirements_from_fips199(asset["fips199"])
    if version == "3.1":
        standard = calculate(cve["cvss_vector"], requirements)
        severity, severity_basis = standard["environmental"], (
            "FIRST CVSS v3.1 Environmental with FIPS 199 requirements "
            + "/".join(f"{k}:{v}" for k, v in requirements.items())
        )
    else:
        standard = None
        severity = reported
        severity_basis = (
            "Reported NVD CVSS score; the Environmental equations are v3.1-only "
            + ("(v3.0 vector)" if version == "3.0" else "(no v3 vector)")
        )

    exploitation, exploitation_basis = ssvc.derive_exploitation(metrics, bool(kev), epss, cve.get("references"))
    automatable, automatable_basis = ssvc.derive_automatable(metrics)
    technical_impact, impact_basis = ssvc.derive_technical_impact(metrics)
    mwb = ssvc.mission_well_being(asset["mission_prevalence"], asset["public_well_being"])
    decision = ssvc.decide(exploitation, automatable, technical_impact, mwb)

    indicators = []
    if alerts > 0:
        indicators.append(f"{int(alerts)} priority-1/2 IDS alert(s) in window")
    if anomaly_confirmed:
        indicators.append("confirmed deviation from baseline traffic")

    return {
        "cve_id": cve.get("cve_id"),
        "device": device,
        "decision": decision,
        "timeline": ssvc.TIMELINE[decision],
        "incident_indicator": bool(indicators),
        "incident_indicators": indicators,
        "severity": severity,
        "severity_basis": severity_basis,
        "cvss_vector_effective": standard["vector"] if standard else None,
        "epss": epss,
        "kev": bool(kev),
        "ssvc": {
            "exploitation": exploitation,
            "exploitation_basis": exploitation_basis,
            "automatable": automatable,
            "automatable_basis": automatable_basis,
            "technical_impact": technical_impact,
            "technical_impact_basis": impact_basis,
            "mission_prevalence": asset["mission_prevalence"],
            "public_well_being": asset["public_well_being"],
            "mission_and_well_being": mwb,
        },
        "version": VERSION,
    }


def priority_key(result):
    """Sort key, highest priority first when used with sorted(..., key=priority_key).

    Negated so ascending sort puts the most urgent first; cve_id and device break exact ties.
    """
    return (
        -ssvc.decision_rank(result["decision"]),
        -int(result["incident_indicator"]),
        -result["severity"],
        -result["epss"],
        str(result.get("cve_id") or ""),
        str(result.get("device") or ""),
    )


def rank(results):
    return sorted(results, key=priority_key)


_CACHE = {"mtime": None, "profile": None}


def current_profile(path=PROFILE_FILE):
    """Load the device profile, reloading only when the file changes on disk."""
    mtime = os.path.getmtime(path)
    if _CACHE["mtime"] != mtime:
        _CACHE["profile"], _CACHE["mtime"] = load_profile(path), mtime
    return _CACHE["profile"]


def assess_finding(row, profile=None):
    """Assess a dashboard finding row; a device with no profile gets NEEDS_RATING.

    row keys: device_type, cve_id, cvss, epss, kev, cvss_vector, nvd_references,
    ids_contribution (live IDS points > 0 only for priority-1/2 alerts), is_anomalous.
    """
    profile = profile or current_profile()
    asset = profile["assets"].get(row.get("device_type"))
    if asset is None:
        return {
            "decision": None,
            "status": "NEEDS_RATING",
            "message": "No FIPS 199 / SSVC rating for this device in standards_profile.json",
            "version": VERSION,
        }
    result = assess(
        {
            "cve_id": row.get("cve_id"),
            "cvss": float(row.get("cvss") or 0),
            "cvss_vector": row.get("cvss_vector"),
            "epss": float(row.get("epss") or 0),
            "kev": bool(row.get("kev")),
            "references": row.get("nvd_references"),
        },
        asset,
        ids_indicator_alerts=1 if float(row.get("ids_contribution") or 0) > 0 else 0,
        anomaly_confirmed=bool(row.get("is_anomalous")),
        device=row.get("device_type"),
    )
    result["status"] = "ASSESSED"
    result["fips199"] = asset["fips199"]
    result["profile_reason"] = asset["reason"]
    result["profile_version"] = profile.get("profile_version")
    return result


def sort_rows(rows):
    """Order dashboard rows by their "standards" result; unrated devices go last."""
    rated = [r for r in rows if r["standards"].get("decision")]
    unrated = [r for r in rows if not r["standards"].get("decision")]
    return sorted(rated, key=lambda r: priority_key(r["standards"])) + unrated
