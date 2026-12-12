"""CISA Stakeholder-Specific Vulnerability Categorization (SSVC), Nov 2022.

Source: CISA SSVC Guide, https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc
(PDF "cisa-ssvc-guide 508c.pdf"). Tables 8 and 9 below are transcribed row by
row from that guide; tests/test_standards_priority.py checks every row.

The decision-point *derivations* (how CAVE-OT evidence becomes an SSVC value)
are documented next to each function with the guide text they rely on.
"""

EXPLOITATION = ("none", "poc", "active")
AUTOMATABLE = ("no", "yes")
TECHNICAL_IMPACT = ("partial", "total")
MISSION_PREVALENCE = ("minimal", "support", "essential")
WELL_BEING = ("minimal", "material", "irreversible")
MISSION_WELL_BEING = ("low", "medium", "high")
DECISIONS = ("Track", "Track*", "Attend", "Act")

# CISA SSVC Guide, Table 1: the guide's own remediation timing for each decision.
TIMELINE = {
    "Track": "Remediate within standard update timelines",
    "Track*": "Remediate within standard update timelines; monitor closely for changes",
    "Attend": "Remediate sooner than standard update timelines (supervisory attention)",
    "Act": "Remediate as soon as possible (supervisory and leadership attention)",
}

# CISA SSVC Guide, Table 8: Mission Prevalence x Public Well-Being -> Mission & Well-Being.
TABLE_8 = {
    ("minimal", "minimal"): "low",
    ("minimal", "material"): "medium",
    ("minimal", "irreversible"): "high",
    ("support", "minimal"): "medium",
    ("support", "material"): "medium",
    ("support", "irreversible"): "high",
    ("essential", "minimal"): "high",
    ("essential", "material"): "high",
    ("essential", "irreversible"): "high",
}

# CISA SSVC Guide, Table 9 (rows 1-36), in the guide's order:
# (Exploitation, Automatable, Technical Impact, Mission & Well-Being) -> Decision.
_ROWS = """
none no partial low Track
none no partial medium Track
none no partial high Track
none no total low Track
none no total medium Track
none no total high Track*
none yes partial low Track
none yes partial medium Track
none yes partial high Attend
none yes total low Track
none yes total medium Track
none yes total high Attend
poc no partial low Track
poc no partial medium Track
poc no partial high Track*
poc no total low Track
poc no total medium Track*
poc no total high Attend
poc yes partial low Track
poc yes partial medium Track
poc yes partial high Attend
poc yes total low Track
poc yes total medium Track*
poc yes total high Attend
active no partial low Track
active no partial medium Track
active no partial high Attend
active no total low Track
active no total medium Attend
active no total high Act
active yes partial low Attend
active yes partial medium Attend
active yes partial high Act
active yes total low Attend
active yes total medium Act
active yes total high Act
"""
TABLE_9 = {tuple(line.split()[:4]): line.split()[4] for line in _ROWS.strip().splitlines()}


def _check(value, allowed, name):
    if value not in allowed:
        raise ValueError(f"{name} must be one of {allowed}, got {value!r}")
    return value


def mission_well_being(mission_prevalence, well_being):
    """Table 8 lookup."""
    return TABLE_8[
        (
            _check(mission_prevalence, MISSION_PREVALENCE, "mission_prevalence"),
            _check(well_being, WELL_BEING, "public_well_being"),
        )
    ]


def decide(exploitation, automatable, technical_impact, mission_and_well_being):
    """Table 9 lookup: the CISA SSVC decision."""
    return TABLE_9[
        (
            _check(exploitation, EXPLOITATION, "exploitation"),
            _check(automatable, AUTOMATABLE, "automatable"),
            _check(technical_impact, TECHNICAL_IMPACT, "technical_impact"),
            _check(mission_and_well_being, MISSION_WELL_BEING, "mission_and_well_being"),
        )
    ]


def decision_rank(decision):
    return DECISIONS.index(_check(decision, DECISIONS, "decision"))


# ── Decision-point derivations ──────────────────────────────────────────────
# CISA guide, "Relevant Decision Points": there is no "unknown" value; CISA
# "identifies the value that is the most reasonable assumption". Where the
# evidence is missing, CAVE-OT assumes the worse value and records that it did.

# CERT/CC SSVC "EPSS Probability as input to Exploitation" example decision
# table (example:DT_EXP:1.0.0), bands from basic:P_5W:1.0.0.
EPSS_ACTIVE = 0.90  # "Treat very high EPSS probabilities as already Active"
EPSS_AMPLIFY = 0.75  # "Amplify high EPSS probabilities" (one category up)
EPSS_POC_TO_ACTIVE = 0.55  # "Assume Public PoCs are Active when ... more likely than not"

# CVSS v3.1 Exploit Code Maturity -> SSVC Exploitation. U ("no exploit code is
# available, or an exploit is theoretical") is SSVC None; P/F/H all describe
# public exploit code, i.e. SSVC Public PoC. CVSS v3.1 Table 9 says Not Defined
# "has the same effect on scoring as assigning High", so X is treated as H.
_E_TO_EXPLOITATION = {"U": "none", "P": "poc", "F": "poc", "H": "poc", "X": "poc"}


def nvd_exploit_evidence(references):
    """Classify NVD reference tags: "exploit", "no_exploit" or None (not analysed).

    NVD analysts tag each reference ("Exploit", "Patch", "Vendor Advisory"...).
    The CISA SSVC guide (Table 2 text) names "the National Vulnerability
    Database (NVD) and links therein" as a source of exploitation evidence. A
    record whose references carry no tags at all has not been analysed, so it
    gives no evidence either way.
    """
    tagged = [r for r in references or [] if isinstance(r, dict) and r.get("tags")]
    if not tagged:
        return None
    return "exploit" if any("Exploit" in r["tags"] for r in tagged) else "no_exploit"


def derive_exploitation(metrics, kev, epss, references=None):
    """Return (value, basis) for SSVC Exploitation.

    1. In CISA KEV -> Active. KEV is CISA's catalogue of vulnerabilities with
       reliable evidence of exploitation in the wild, which is the guide's
       Table 2 definition of Active; CERT/CC DT_EXP rule "Prioritize vuls in
       KEV as Active".
    2. Otherwise the starting value comes from, in order:
       a. CVSS Exploit Code Maturity when the vector defines it (CERT/CC DT_EXP
          default rule "Use CVSS Exploit Maturity");
       b. NVD reference tags: an "Exploit" reference is a public PoC (CISA
          Table 2: "public PoC exists in sources such as Metasploit or ...
          ExploitDB"); analysed references with none is None (CERT/CC SSVC
          Exploitation: if searches find no exploit, the answer is None);
       c. no evidence at all: CVSS E Not Defined is treated as High (CVSS v3.1
          Table 9), i.e. Public PoC - the cautious assumption.
    3. Then the CERT/CC DT_EXP EPSS rules.
    """
    if kev:
        return "active", "Listed in CISA KEV (CISA SSVC Table 2 'Active'; CERT/CC DT_EXP rule 1)"
    e = (metrics or {}).get("E", "X")
    evidence = nvd_exploit_evidence(references)
    if e != "X":
        value, basis = _E_TO_EXPLOITATION[e], f"CVSS Exploit Code Maturity E:{e}"
    elif evidence == "exploit":
        value, basis = "poc", "NVD reference tagged 'Exploit' (public PoC, CISA SSVC Table 2)"
    elif evidence == "no_exploit":
        value, basis = "none", "NVD-analysed references contain no 'Exploit' reference (None)"
    else:
        value, basis = "poc", "No exploit evidence available: CVSS E Not Defined treated as High (assumption, Public PoC)"
    if epss >= EPSS_ACTIVE:
        return "active", f"{basis}; EPSS {epss:.3f} >= 0.90 (CERT/CC DT_EXP rule 2)"
    if epss >= EPSS_AMPLIFY:
        bumped = EXPLOITATION[min(EXPLOITATION.index(value) + 1, 2)]
        return bumped, f"{basis}; EPSS {epss:.3f} in [0.75, 0.90) raises one step (CERT/CC DT_EXP rule 3)"
    if epss >= EPSS_POC_TO_ACTIVE and value == "poc":
        return "active", f"{basis}; EPSS {epss:.3f} in [0.55, 0.75) with Public PoC (CERT/CC DT_EXP rule 4)"
    return value, basis


def derive_automatable(metrics):
    """Return (value, basis) for SSVC Automatable from CVSS base metrics.

    CISA guide Table 4 / p.5: kill-chain steps 1-4 are not automatable when a
    barrier exists - the user must be authenticated (PR != N), the component is
    not network reachable (AV != N), weaponization needs human direction per
    target (UI:R), or exploitation is frustrated by conditions outside the
    attacker's control (AC:H). "If the vulnerability allows unauthenticated
    remote code execution ... the response is likely yes." With no vector,
    CERT/CC SSVC Automatable: "the safer answer to assume is yes".
    """
    if not metrics:
        return "yes", "No CVSS vector: assumed Yes (CERT/CC SSVC Automatable default)"
    barriers = [
        label
        for key, ok, label in (
            ("AV", "N", "not network-reachable"),
            ("AC", "L", "high attack complexity"),
            ("PR", "N", "authentication required"),
            ("UI", "N", "user interaction required"),
        )
        if metrics.get(key) != ok
    ]
    if barriers:
        return "no", "Barrier present: " + ", ".join(barriers) + " (CISA SSVC Table 4)"
    return "yes", "AV:N/AC:L/PR:N/UI:N - no kill-chain barrier (CISA SSVC Table 4)"


def derive_technical_impact(metrics):
    """Return (value, basis) for SSVC Technical Impact from CVSS impact metrics.

    CISA guide Table 3: Total = "total control over the behavior of the
    software, or ... total disclosure of all information"; "A denial-of-service
    attack is a form of limited control" (Partial). CVSS v3.1 C:H is "total
    loss of confidentiality" (all resources divulged) and I:H is "total loss of
    integrity"; either meets the Total definition. A-only impact is Partial.
    """
    if not metrics:
        return "total", "No CVSS vector: assumed Total (worse value, CISA SSVC 'most reasonable assumption')"
    if metrics.get("C") == "H" or metrics.get("I") == "H":
        return "total", "C:H or I:H - total disclosure or control (CISA SSVC Table 3)"
    return "partial", "No total C or I loss; availability-only or limited impact is Partial (CISA SSVC Table 3)"
