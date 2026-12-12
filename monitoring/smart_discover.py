"""Extract observed endpoint and protocol metadata from captured testbed traffic."""

import os
import re

from scapy.all import IP, TCP, UDP, rdpcap

import sys

# Running this file directly (python monitoring/smart_discover.py) puts only its own folder on the
# import path, so add the project root to reach the other feature folders.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from monitoring.ids_context import risk_context
from common.pipeline_paths import ENGINE_FOLDER
from common.snapshot_io import atomic_json

PORT_MAP = {
    502: {"service": "Modbus", "device_type": "Dosing_Pump_PLC", "zone": "OT"},
    10201: {"service": "S7comm", "device_type": "Filtration_PLC", "zone": "OT"},
    47808: {"service": "BACnet", "device_type": "Ventilation_Controller", "zone": "OT"},
    20000: {"service": "DNP3", "device_type": "Water_Level_RTU", "zone": "OT"},
    5020: {"service": "Modbus", "device_type": "WaterQuality_Sensor", "zone": "OT"},
    6230: {"service": "IPMI", "device_type": "SCADA_Server", "zone": "IT"},
    80: {"service": "HTTP", "device_type": "HMI_Interface", "zone": "IT"},
    5031: {"service": "Modbus", "device_type": "Turbidity_Sensor_PLC", "zone": "OT"},
    5032: {"service": "Modbus", "device_type": "UV_Disinfection_PLC", "zone": "OT"},
    10203: {"service": "S7comm", "device_type": "Reservoir_Level_PLC", "zone": "OT"},
    10204: {"service": "S7comm", "device_type": "Booster_Pump_PLC", "zone": "OT"},
    20001: {"service": "DNP3", "device_type": "Flow_Meter_RTU", "zone": "OT"},
    8080: {"service": "HTTP", "device_type": "Backup_HMI_Interface", "zone": "IT"},
    443: {"service": "HTTPS", "device_type": "Historian", "zone": "IT"},
    2222: {"service": "SSH", "device_type": "Engineering_WS", "zone": "IT"},
}

CONPOT_CONFIG = {
    502: {
        "vendor": "Schneider Electric",
        "product": "Modicon M340",
        "firmware": "2.39",
        "description": "Chemical dosing pump controller",
    },
    10201: {
        "vendor": "Siemens",
        "product": "S7-300",
        "firmware": "V3.2.5",
        "description": "Water filtration system PLC",
    },
    47808: {
        "vendor": "Siemens",
        "product": "APOGEE PXC",
        "firmware": "1.2",
        "description": "Chemical storage ventilation",
    },
    20000: {
        "vendor": "General Electric",
        "product": "D20MX",
        "firmware": "8.0",
        "description": "Remote water level RTU",
    },
    5020: {
        "vendor": "Schneider Electric",
        "product": "Modicon M221",
        "firmware": "1.8",
        "description": "Water quality sensor controller",
    },
    6230: {
        "vendor": "Dell",
        "product": "iDRAC 8",
        "firmware": "2.40.40",
        "description": "SCADA server remote management",
    },
    80: {
        "vendor": "Siemens",
        "product": "WinCC OA",
        "firmware": "3.17",
        "description": "Plant engineer HMI web interface",
    },
    5031: {
        "vendor": "Schneider Electric",
        "product": "Modicon M221",
        "firmware": "1.6",
        "description": "Water turbidity monitoring sensor",
    },
    5032: {
        "vendor": "Schneider Electric",
        "product": "Modicon M340",
        "firmware": "2.10",
        "description": "UV disinfection system controller",
    },
    10203: {
        "vendor": "Siemens",
        "product": "S7-1200",
        "firmware": "V4.1",
        "description": "Reservoir water level controller",
    },
    10204: {
        "vendor": "Siemens",
        "product": "S7-300",
        "firmware": "V3.1",
        "description": "Booster pump station controller",
    },
    20001: {
        "vendor": "General Electric",
        "product": "D20MX",
        "firmware": "7.5",
        "description": "Distribution network flow meter RTU",
    },
    8080: {
        "vendor": "Siemens",
        "product": "WinCC OA",
        "firmware": "3.15",
        "description": "Backup HMI for emergency operations",
    },
    443: {
        "vendor": "OSIsoft",
        "product": "PI Server",
        "firmware": "3.4.400",
        "description": "Plant data historian secure web interface",
    },
    2222: {
        "vendor": "Cisco",
        "product": "ASA Firewall",
        "firmware": "9.16.4",
        "description": "Network DMZ gateway SSH management",
    },
}

CRITICALITY_MAP = {
    "Filtration_PLC": 0.98,
    "Dosing_Pump_PLC": 0.97,
    "UV_Disinfection_PLC": 0.96,
    "SCADA_Server": 0.95,
    "Booster_Pump_PLC": 0.93,
    "Reservoir_Level_PLC": 0.91,
    "Water_Level_RTU": 0.90,
    "WaterQuality_Sensor": 0.88,
    "Flow_Meter_RTU": 0.87,
    "Turbidity_Sensor_PLC": 0.84,
    "HMI_Interface": 0.70,
    "Backup_HMI_Interface": 0.65,
    "Historian": 0.60,
    "Ventilation_Controller": 0.55,
    "Engineering_WS": 0.55,
    "Linux_Server": 0.50,
}


def read_suricata_alerts(log_file="/var/log/suricata/fast.log", *, now=None, window_seconds=None):
    """Read Suricata's fast.log and turn each recent alert line into a dictionary (message,
    severity, source, destination port, time).
    """
    from monitoring.ids_context import fast_timestamp, recent_events
    from risk_scoring.risk_policy import ALERT_WINDOW_SECONDS

    alerts = []
    try:
        with open(log_file, "r") as log:
            for line in log:
                line = line.strip()
                if not line:
                    continue
                msg_match = re.search(r"\[\*\*\] \[.*?\] (.+?) \[\*\*\]", line)
                port_match = re.search(r"-> [\d\.]+:(\d+)", line)
                src_match = re.search(r"(\d+\.\d+\.\d+\.\d+):\d+ -> ", line)
                if not msg_match or not port_match:
                    continue
                try:
                    timestamp = fast_timestamp(line.split()[0], now).isoformat()
                except ValueError:
                    continue
                msg = msg_match.group(1).strip()
                dest_port = int(port_match.group(1))
                src_ip = src_match.group(1) if src_match else "unknown"
                priority_match = re.search(r"\[Priority: (\d+)\]", line)
                if priority_match:
                    severity = int(priority_match.group(1))
                else:
                    # Wording is not priority evidence. Missing explicit
                    # priority remains informational for numeric scoring.
                    severity = 3
                alerts.append(
                    {
                        "timestamp": timestamp,
                        "signature_id": re.search(r"\[\*\*\] \[(.*?)\]", line).group(1),
                        "message": msg,
                        "dest_port": dest_port,
                        "src_ip": src_ip,
                        "src_port": int(re.search(r":(\d+) -> ", line).group(1))
                        if src_match
                        else None,
                        "dest_ip": re.search(r"-> ([\d\.]+):", line).group(1),
                        "severity": severity,
                    }
                )
    except Exception as e:
        print(f"[!] Suricata log error: {e}")
    return recent_events(
        alerts, now, ALERT_WINDOW_SECONDS if window_seconds is None else window_seconds
    )


def observed_transport(packet, service):
    """Recognize plaintext application bytes; ports alone never establish TLS."""
    if TCP not in packet:
        return None, None
    payload = bytes(packet[TCP].payload)
    if payload.startswith((b"HTTP/", b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ")):
        return False, "HTTP"
    if (
        service == "Modbus"
        and len(payload) >= 8
        and payload[2:4] == b"\x00\x00"
        and int.from_bytes(payload[4:6], "big") == len(payload) - 6
        and payload[7] in (1, 2, 3, 4, 5, 6, 15, 16)
    ):
        return False, "Modbus"
    return None, None


def discover_assets(pcap_file):
    """Find the plant devices in a packet capture: every destination port that received traffic
    becomes a device, with its packet count, talkers and average packet size.
    """
    print(f"[*] Reading: {pcap_file}")
    packets = rdpcap(pcap_file)
    print(f"[*] Packets loaded: {len(packets)}")
    assets = {}
    for pkt in packets:
        if IP not in pkt:
            continue
        src = pkt[IP].src
        dst = pkt[IP].dst
        port = None
        src_port = None
        if TCP in pkt:
            port = pkt[TCP].dport
            src_port = pkt[TCP].sport
        elif UDP in pkt:
            port = pkt[UDP].dport
            src_port = pkt[UDP].sport
        if not port:
            continue
        actual_port = None
        actual_dst = None
        if port in PORT_MAP:
            actual_port = port
            actual_dst = dst
        elif src_port and src_port in PORT_MAP:
            actual_port = src_port
            actual_dst = src
        if not actual_port:
            # Observe destination service candidates; arbitrary traffic cannot establish identity.
            if TCP in pkt and not (int(pkt[TCP].flags) & 0x02 and not int(pkt[TCP].flags) & 0x10):
                continue
            actual_port, actual_dst = port, dst
            if not actual_port:
                continue
        asset_key = f"{actual_dst}:{actual_port}"
        if asset_key not in assets:
            known_device = PORT_MAP.get(
                actual_port, {"device_type": "Unknown", "service": "Unknown", "zone": "Unknown"}
            ).copy()
            known_device["ip"] = actual_dst
            known_device["port"] = actual_port
            known_device["talkers"] = set()
            known_device["packet_count"] = 0
            known_device["total_size"] = 0
            if actual_port in CONPOT_CONFIG:
                known_device.update(CONPOT_CONFIG[actual_port])
                known_device["identity_source"] = "configured_testbed_inventory"
                known_device["identity_verified"] = False
            else:
                known_device["vendor"] = "Unknown"
                known_device["product"] = "Unknown"
                known_device["firmware"] = "Unknown"
                known_device["description"] = "Observed endpoint; identity unresolved"
                known_device["identity_source"] = "passive_endpoint"
                known_device["identity_verified"] = False
            known_device["criticality"] = CRITICALITY_MAP.get(known_device["device_type"], 0.5)
            assets[asset_key] = known_device
        encrypted, protocol = observed_transport(pkt, assets[asset_key].get("service"))
        if encrypted is not None:
            assets[asset_key]["encrypted"] = encrypted
            assets[asset_key]["transport_evidence"] = (
                "Recognized plaintext application payload at capture point"
            )
            assets[asset_key]["service"] = protocol
        assets[asset_key]["talkers"].add(src)
        assets[asset_key]["packet_count"] += 1
        assets[asset_key]["total_size"] += len(pkt)
    return assets


def run(pcap_file):
    """One discovery step: find devices in the capture, attach their configured identity and recent
    alerts, and write assets.json and suricata_context.json.
    """
    print("\n" + "=" * 60)
    print("  STEP 1: Asset Discovery from PCAP")
    print("=" * 60)
    assets = discover_assets(pcap_file)
    print(f"[+] Discovered {len(assets)} assets")

    print("\n" + "=" * 60)
    print("  STEP 2: Reading Suricata Alerts")
    print("=" * 60)
    alerts = read_suricata_alerts()
    print(f"[+] Found {len(alerts)} alerts")

    assets_output = []
    suricata_output = []

    for key, asset in assets.items():
        port = asset["port"]
        asset_alerts = [
            a
            for a in alerts
            if a["dest_port"] == port and a.get("dest_ip", asset["ip"]) == asset["ip"]
        ]
        alert_count = len(asset_alerts)
        alert_severity = min((a["severity"] for a in asset_alerts), default=3)
        is_attacked = 1 if any(a["severity"] == 1 for a in asset_alerts) else 0

        assets_output.append(
            {
                "ip": asset["ip"],
                "port": port,
                "service": asset["service"],
                "device_type": asset["device_type"],
                "zone": asset["zone"],
                "vendor": asset.get("vendor"),
                "product": asset.get("product"),
                "firmware": asset.get("firmware"),
                "identity_source": asset.get("identity_source"),
                "identity_verified": asset.get("identity_verified", False),
                "firmware_source": asset.get("identity_source"),
                "firmware_verified": False,
                "encrypted": asset.get("encrypted"),
                "transport_evidence": asset.get("transport_evidence"),
                "description": asset.get("description"),
                "criticality": asset["criticality"],
                "packet_count": asset["packet_count"],
                "talkers": list(asset["talkers"]),
                "avg_packet_size": round(asset["total_size"] / asset["packet_count"], 1)
                if asset["packet_count"]
                else 0.0,
            }
        )

        suricata_output.append(
            {
                "ip": asset["ip"],
                "port": port,
                "service": asset["service"],
                "device_type": asset["device_type"],
                "zone": asset["zone"],
                "vendor": asset.get("vendor"),
                "product": asset.get("product"),
                "firmware": asset.get("firmware"),
                "description": asset.get("description"),
                "criticality": asset["criticality"],
                "alert_count": alert_count,
                "alert_severity": alert_severity,
                "is_attacked": is_attacked,
                "alert_messages": [a["message"] for a in asset_alerts],
                **risk_context(asset_alerts),
            }
        )

    atomic_json(os.path.join(ENGINE_FOLDER, "assets.json"), assets_output)
    print(f"\n[+] assets.json saved -> {len(assets_output)} assets")

    atomic_json(os.path.join(ENGINE_FOLDER, "suricata_context.json"), suricata_output)
    print(f"[+] suricata_context.json saved -> {len(suricata_output)} assets")

    print("\n" + "=" * 60)
    print("  WATER TREATMENT PLANT - DISCOVERY SUMMARY")
    print("=" * 60)
    for a in assets_output:
        ctx = next(s for s in suricata_output if s["port"] == a["port"])
        attacked = "UNDER ATTACK" if ctx["is_attacked"] else "Normal"
        print(f"\n  {a['device_type']}")
        print(f"  {a['vendor']} {a['product']} fw {a['firmware']}")
        print(f"  IP:Port     : {a['ip']}:{a['port']}")
        print(f"  Zone        : {a['zone']} | Criticality: {a['criticality']}")
        print(f"  Alerts      : {ctx['alert_count']} | {attacked}")
        print("-" * 60)

    print("\n[+] Done. Feed assets.json into your model.")


if __name__ == "__main__":
    run(os.path.join(ENGINE_FOLDER, "test_all.pcap"))
