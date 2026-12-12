"""Reproducible component timing; synthetic inputs do not measure accuracy."""

import argparse
import json
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import networkx as nx

from attack_paths import attack_path
from risk_scoring.contextual_risk import score_details


def benchmark():
    cve = {
        "cve_id": "CVE-2020-1234",
        "cvss": 8,
        "epss": 0.1,
        "kev": False,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    }
    started = time.perf_counter()
    for _ in range(2000):
        score_details(cve, 0.9, {})
    rate = 2000 / (time.perf_counter() - started)
    result = {
        "input_type": "Synthetic component benchmark, not live throughput or detection accuracy",
        "scoring_operations_per_second": round(rate, 2),
        "scoring_target_50_per_second_met": rate >= 50,
        "graphs": [],
    }
    for size, budget in ((100, 8), (500, 15)):
        rng = random.Random(42)
        names = list(dict.fromkeys(attack_path.ENTRY_POINTS + attack_path.TARGETS))
        names += ["synthetic_" + str(i) for i in range(size - len(names))]
        graph = nx.DiGraph()
        for n in names:
            graph.add_node(n, risk_score=5, zone="OT", criticality=0.5)
        for n in names:
            for dst in rng.sample(names, min(4, size)):
                if dst != n:
                    graph.add_edge(n, dst, weight=0.2)
        started = time.perf_counter()
        paths = attack_path.compute_paths(graph)
        elapsed = time.perf_counter() - started
        result["graphs"].append(
            {
                "assets": size,
                "seconds": round(elapsed, 4),
                "paths": len(paths),
                "max_hops": 7,
                "target_seconds": budget,
                "target_met": elapsed <= budget,
            }
        )
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report",
        type=Path,
        default=Path(__file__).resolve().parent
        / "reports"
        / ("component-benchmark-" + datetime.now(timezone.utc).date().isoformat() + ".json"),
    )
    args = parser.parse_args()
    result = benchmark()
    path = args.report
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
