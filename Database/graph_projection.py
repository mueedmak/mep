"""Recompute configured path costs after host-side applicability enrichment."""

import json


def refresh(conn):
    """Rebuild the attack-path table from the devices and risk scores currently in the database."""
    import networkx as nx
    import psycopg2.extras

    from attack_paths.attack_path import TOPOLOGY_EDGES, compute_paths

    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT * FROM attack_path_nodes")
        graph = nx.DiGraph()
        for node in cur.fetchall():
            graph.add_node(node["device_name"], **dict(node))
        if not graph:
            return
        for src, dst, _ in TOPOLOGY_EDGES:
            if src in graph and dst in graph:
                for a, b in ((src, dst), (dst, src)):
                    graph.add_edge(a, b, weight=1 / max(graph.nodes[a]["risk_score"], 0.01))
        paths = compute_paths(graph)
        cur.execute("DELETE FROM attack_paths")
        for p in paths:
            cur.execute(
                """INSERT INTO attack_paths(entry_asset,target_asset,hops,cost,max_risk_on_path,path_json)
                VALUES(%s,%s,%s,%s,%s,%s)""",
                (
                    p["entry"],
                    p["target"],
                    p["hops"],
                    p["cost"],
                    p["max_risk_on_path"],
                    json.dumps(p["path"]),
                ),
            )
