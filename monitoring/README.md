# Passive monitoring

Runs the monitoring engine: watches simulated plant traffic, finds devices, reads Suricata alerts and spots unusual traffic. Pages: Home (scan control), Assets, Alerts.

| File | What it does |
|---|---|
| `anomaly_detector.py` | Learns each device's normal traffic and flags devices whose traffic stays unusual for several cycles. |
| `cave_monitor.py` | Coordinate isolated testbed traffic, capture and versioned monitoring cycles. |
| `docker_backend.py` | Run the same Compose project through native Docker or installed WSL Docker. |
| `ids_context.py` | Timestamped IDS evidence used in a finite recent scoring window. |
| `smart_discover.py` | Extract observed endpoint and protocol metadata from captured testbed traffic. |

See [PROJECT_STRUCTURE.md](../PROJECT_STRUCTURE.md) for how this folder fits into the whole system.
