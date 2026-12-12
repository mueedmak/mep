"""The opt-in availability demo suppresses traffic without inventing database state."""

import json

from monitoring import cave_monitor as monitor


def test_repeating_availability_and_disable(tmp_path, monkeypatch):
    monkeypatch.setenv("CAVE_OT_DOCKER", "1")
    monkeypatch.setattr(monitor, "SHARED_DIR", str(tmp_path))
    monkeypatch.setattr(
        monitor,
        "_availability_demo",
        {
            "signature": None,
            "started": None,
            "muted_asset": None,
        },
    )
    monkeypatch.setattr(monitor, "status", dict(monitor.status))
    clock = [100.0]
    monkeypatch.setattr(monitor.time, "monotonic", lambda: clock[0])
    config = tmp_path / "availability-demo.json"
    config.write_text(
        json.dumps(
            {
                "enabled": True,
                "asset": "Booster_Pump_PLC",
                "offline_seconds": 60,
                "online_seconds": 60,
            }
        )
    )
    asset = "Booster_Pump_PLC"
    for elapsed, expected in [
        (0, "OFFLINE"),
        (59, "OFFLINE"),
        (60, "ONLINE"),
        (119, "ONLINE"),
        (120, "OFFLINE"),
    ]:
        clock[0] = 100 + elapsed
        monitor.apply_availability_demo()
        assert monitor.status[asset] == expected
        if expected == "OFFLINE":
            assert monitor.send_pkt(asset) is False
    config.write_text('{"enabled": false}')
    monitor.apply_availability_demo()
    assert monitor.status[asset] == "ONLINE"
    assert monitor._availability_demo["muted_asset"] is None


def test_demo_is_inert_outside_docker(monkeypatch):
    monkeypatch.delenv("CAVE_OT_DOCKER", raising=False)
    before = dict(monitor.status)
    monitor.apply_availability_demo()
    assert monitor.status == before
