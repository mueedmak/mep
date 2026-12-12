"""Regression coverage for new workflows."""

import networkx as nx
import pytest

from Database.evidence_store import identity_fingerprint, validate_evidence
from common.pipeline_paths import load_environment
from Remediation.remediation_advisor import RemediationOutput


def test_environment_is_literal_and_does_not_override_process(tmp_path, monkeypatch):
    monkeypatch.setenv("CAVE_TEST_EXISTING", "process")
    p = tmp_path / ".env"
    p.write_text('CAVE_TEST_EXISTING=file\nCAVE_TEST_LITERAL="$(do-not-execute)"\n')
    monkeypatch.delenv("CAVE_TEST_LITERAL", raising=False)
    load_environment(p)
    import os

    assert os.environ["CAVE_TEST_EXISTING"] == "process"
    assert os.environ["CAVE_TEST_LITERAL"] == "$(do-not-execute)"
    monkeypatch.delenv("CAVE_TEST_LITERAL")


def test_attestation_is_tied_to_observed_firmware():
    a = {
        "ip": "192.0.2.1",
        "port": 502,
        "vendor": "Siemens",
        "product": "S7-300",
        "firmware": "3.2",
    }
    assert identity_fingerprint(a) != identity_fingerprint({**a, "firmware": "3.3"})
    with pytest.raises(ValueError, match="Verify"):
        validate_evidence(
            {
                "reviewer": "Analyst",
                "source": "Inventory report 123",
                "rationale": "Verified all identity fields against inventory.",
            }
        )


def test_recommendation_summary_limit():
    with pytest.raises(ValueError, match="150"):
        RemediationOutput(
            recommendation="word " * 151,
            rationale="Evidence",
            ot_safety_note="Test rollback",
            requires_maintenance_window=True,
            confidence=0.8,
        )


def test_path_limit_finds_eligible_alternative(monkeypatch):
    from attack_paths import attack_path

    monkeypatch.setattr(attack_path, "ENTRY_POINTS", ["start"])
    monkeypatch.setattr(attack_path, "TARGETS", ["target"])
    g = nx.DiGraph()
    chain = ["start"] + [f"n{i}" for i in range(8)] + ["target"]
    for a, b in zip(chain, chain[1:]):
        g.add_edge(a, b, weight=0.01)
    g.add_edge("start", "target", weight=2)
    for n in g:
        g.nodes[n].update(risk_score=1, zone="OT", criticality=0.5)
    records = attack_path.compute_paths(g)
    assert len(records) == 1 and records[0]["path"] == ["start", "target"]
    assert records[0]["cost"] == 2 and records[0]["hops"] == 1
