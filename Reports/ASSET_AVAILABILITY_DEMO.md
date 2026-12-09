# Repeating simulated asset availability

The Docker testbed supports an opt-in traffic availability demo for one configured device. The enabled demonstration targets **Booster_Pump_PLC**, localhost port **10204**, with 60 seconds of muted activity followed by 60 seconds of resumed activity.

Phases are sampled at the beginning of a complete discovery cycle. The dashboard therefore updates after capture, analysis and ingestion, plus its regular refresh interval. It does not change at an exact wall-clock second.

The demo suppresses generated traffic for the chosen endpoint. It does not stop a physical device, interrupt a real plant or write fabricated ACTIVE/INACTIVE database values. The testbed's shared multi-port listener remains running. Normal discovery and snapshot ingestion determine whether the asset was recently observed.

Open the Assets page and find **Booster_Pump_PLC**, port **10204**. Its status alternates INACTIVE and ACTIVE. The inventory retains the same asset ID and historical findings, while the recently observed count changes between 14 and 15. The inventory total stays 15. This demonstrates disappearance and return of an existing asset, rather than discovery of a previously unknown identity.

## Configuration

The local runtime file `docker/shared/availability-demo.json` contains:

```json
{
  "enabled": true,
  "asset": "Booster_Pump_PLC",
  "offline_seconds": 60,
  "online_seconds": 60
}
```

To stop the demo, set `enabled` to `false` or remove that file. Normal traffic resumes on the next discovery cycle. The file is intentionally excluded from Git as runtime configuration. The feature is inactive without explicit configuration and does not run outside the Docker testbed.

Tests: `tests/test_availability_demo.py`. Live verification, when complete: `Testing/reports/availability-demo-2026-12-09.json`.
