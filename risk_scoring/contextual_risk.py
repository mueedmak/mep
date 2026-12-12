"""FIRST CVSS severity plus explicitly custom operational prioritization.
Full v3.1 vectors permit Environmental scoring. Legacy records retain their
reported CVSS; missing vectors/CIA are never reverse-engineered.
"""

from risk_scoring.cvss31 import IMPACT, calculate, parse
from risk_scoring.risk_policy import (
    ANOMALY_MAX_POINTS,
    CRITICALITY_FLOOR,
    CVSS_REQUIREMENTS,
    EPSS_MAX_POINTS,
    IDS_MAX_POINTS,
    IDS_SEVERITY_WEIGHT,
    IDS_WEIGHTED_EVENT_CAPACITY,
    KEV_POINTS,
    POLICY_VERSION,
)
from common.validation import number

VERSION = "cave-ot-3"
SEVERITY_WEIGHT = IDS_SEVERITY_WEIGHT


def _cvss30_impacts(vector):
    """C/I/A weights from a CVSS v3.0 vector, or None.

    v3.0 and v3.1 share the metric grammar and the N/L/H impact weights
    (0 / 0.22 / 0.56), so the strict v3.1 parser validates the vector. Only the
    impact weights are taken; severity stays the reported score because the
    Environmental equations are v3.1-specific. CVSS v2 is not mapped: its
    weights (0.275 / 0.660) differ.
    """
    if not isinstance(vector, str) or not vector.startswith("CVSS:3.0/"):
        return None
    try:
        metrics = parse("CVSS:3.1/" + vector[len("CVSS:3.0/") :])
    except ValueError:
        return None
    return tuple(IMPACT[metrics[k]] for k in ("C", "I", "A"))


def get_risk_tier(score):
    """Map a custom 0–10 priority to project display bands, not a risk probability."""
    score = number(score, "risk_score", 0, 10)
    # FIRST numeric boundaries reused for project priority; zero priority LOW.
    return next(
        tier_name
        for limit, tier_name in ((9, "CRITICAL"), (7, "HIGH"), (4, "MEDIUM"), (0, "LOW"))
        if score >= limit
    )


def score_details(
    cve,
    criticality,
    cia_lookup,
    alert_count=0,
    alert_severity=3,
    anomaly_score=0,
    *,
    weighted_alert_count=None,
    security_requirements=None,
):
    """Return standard severity and explicitly custom priority contributions.

    A complete supported vector is required for Environmental scoring. Threat
    and local observations never reconstruct missing CVSS metrics. Criticality
    and bonus coefficients are project assumptions, not standards constants."""
    cvss = number(cve.get("cvss", 0), "cvss", 0, 10)
    epss = number(cve.get("epss", 0), "epss", 0, 1)
    crit = number(criticality, "criticality", 0, 1)
    count = number(alert_count, "alert_count", 0, 1e12)
    anomaly = number(anomaly_score, "anomaly_score", 0, 1)
    kev = cve.get("kev", False)
    if kev not in (False, True, 0, 1):
        raise ValueError("kev must be boolean")
    if alert_severity not in SEVERITY_WEIGHT:
        raise ValueError("alert_severity must be 1, 2, or 3")
    requirements = (
        {k: value for k, value in CVSS_REQUIREMENTS.items() if value != "X"}
        if security_requirements is None
        else security_requirements
    )
    standard = None
    reason = "Full CVSS v3.1 vector unavailable; reported CVSS retained"
    vector = cve.get("cvss_vector")
    if isinstance(vector, str) and vector.startswith("CVSS:3.1/"):
        try:
            standard = calculate(vector, requirements)
            reason = "FIRST CVSS v3.1 Environmental calculation"
        except ValueError as e:
            reason = "Invalid CVSS vector or requirements; reported CVSS retained: " + str(e)
    impacts = standard["impacts"] if standard else cia_lookup.get(cve.get("cve_id"))
    source = "cvss_vector" if standard else "db" if impacts is not None else "unknown"
    if impacts is None and (v30 := _cvss30_impacts(vector)) is not None:
        impacts, source = v30, "cvss30_vector"
    if impacts is not None:
        if len(impacts) != 3:
            raise ValueError("CIA lookup requires three impacts")
        confidentiality_impact, integrity_impact, availability_impact = [number(value, "CIA impact", 0, 1) for value in impacts]
    else:
        confidentiality_impact = integrity_impact = availability_impact = None
    severity = standard["environmental"] if standard else cvss
    base = severity * (CRITICALITY_FLOOR + (1 - CRITICALITY_FLOOR) * crit)
    exploit = epss * EPSS_MAX_POINTS + (KEV_POINTS if kev else 0)
    # Live callers supply recent per-event weights. Homogeneous counts are
    # retained for legacy/offline callers, without claiming live freshness.
    weighted = (
        number(weighted_alert_count, "weighted alerts", 0, 1e12)
        if weighted_alert_count is not None
        else count * SEVERITY_WEIGHT[alert_severity]
    )
    ids = min(weighted / IDS_WEIGHTED_EVENT_CAPACITY, 1) * IDS_MAX_POINTS
    anomaly_contribution = anomaly * ANOMALY_MAX_POINTS
    total = base + exploit + ids + anomaly_contribution
    score = round(min(total, 10), 1)
    return {
        "risk_score": score,
        "risk_tier": get_risk_tier(score),
        "priority_total": round(total, 6),
        "c_impact": confidentiality_impact,
        "i_impact": integrity_impact,
        "a_impact": availability_impact,
        "cia_source": source,
        "score_version": VERSION,
        "policy_version": POLICY_VERSION,
        "severity_basis": reason,
        "cvss_environmental": standard["environmental"] if standard else None,
        "cvss_environmental_vector": standard["vector"] if standard else None,
        "cvss_severity_tier": ("NONE" if cvss == 0 else get_risk_tier(cvss)),
        "contributions": {
            "base": round(base, 3),
            "exploitation": round(exploit, 3),
            "ids": round(ids, 3),
            "confirmed_anomaly": round(anomaly_contribution, 3),
        },
    }


def score_cve(
    cve, criticality, cia_lookup, alert_count=0, alert_severity=3, anomaly_score=0, **kwargs
):
    """Preserve the legacy score/CIA tuple API while sharing the detailed scorer."""
    details = score_details(
        cve, criticality, cia_lookup, alert_count, alert_severity, anomaly_score, **kwargs
    )
    return details["risk_score"], details["c_impact"], details["i_impact"], details["a_impact"], details["cia_source"]
