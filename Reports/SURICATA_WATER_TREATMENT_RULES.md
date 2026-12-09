# CAVE-OT Suricata rules for the simulated water-treatment plant

## What these rules claim

`docker/engine/ot-rules.rules` contains custom rules for the CAVE-OT testbed.
They provide visibility into configured service traffic, observe Modbus write
operations for review, and flag configured traffic-rate thresholds as events
that need investigation. They are not an official Suricata, IEC, NIST, or
industry-issued water-plant ruleset. An alert is evidence of a matching packet
pattern, not proof of an attack or unsafe process condition.

## Basis and limits

- NIST SP 800-82 Rev. 3, §6.3.2.1 recommends network monitoring and baselining
  communications in OT environments. Its OT monitoring discussion calls for
  tuning and testing alerts in the target environment. It does not prescribe
  CAVE-OT's port list, rates, priority values, or numeric thresholds.
- IEC 62443-3-3 SR 6.2 is the continuous-monitoring system requirement. The
  cited requirement is an objective, not a downloadable signature set and not
  evidence that this student testbed is IEC compliant.
- The Modbus function codes follow the protocol behavior represented in
  Suricata's Modbus parser documentation: 5 writes a single coil, 6 writes a
  single holding register, 15 writes multiple coils, and 16 writes multiple
  holding registers. The rules only identify these protocol operations.
- MITRE ATT&CK for ICS T0836 (Modify Parameter) is a behavior reference for
  investigation context. A legitimate operator may also write parameters;
  identity, authorization, and process effect are not inferred here.

## Rule groups

| Group | What a match means | Priority | Limitation |
| --- | --- | --- | --- |
| Configured service traffic (SIDs 9000101–9000108) | Application payload/datagram observed toward a configured testbed service port | 3 (lowest urgency) | Inventory/visibility event, not an attack detection |
| Modbus function codes 5, 6, 15, 16 (SIDs 9000201–9000204) | A Modbus request asks to write coils or holding registers | 2 (review) | Cannot determine approved operator, intended value, or water-quality consequence |
| TCP SYN thresholds (SIDs 9000301–9000314) | At least 30 matching SYN packets from a source to an individual configured endpoint within 5 seconds; `type both` limits subsequent alerts in that window | 2 (review) | Project-set experimental threshold; retransmits may count; not a brute-force label and not baselined |
| BACnet-port UDP threshold (SID 9000315) | At least 40 UDP datagrams from a source to port 47808 within 5 seconds, with alert limiting per window | 2 (review) | Project-set experimental threshold; no BACnet operation parsing or malicious-intent inference |

Suricata defines priority 1 as the highest urgency and larger numbers as lower
urgency. These rule priority values are reporting choices, not an attack
probability or a standard severity scale. The project risk formula separately
decides whether/how those values affect asset prioritization.

## Simulator-specific caveats

The current engine generates Modbus function 3 (read holding registers) during
normal traffic. The honeypot listener returns canned bytes and does not emulate
PLC control logic. Therefore normal demo traffic must not produce the four
Modbus-write alerts. The offline packet probe uses function 3 and function 6
fixtures to check this distinction. It does not yet exercise function codes 5,
15, or 16, nor does it prove detection on a physical plant.

The synthetic services share localhost. The source address cannot identify an
engineering workstation or operator, and the testbed has no real process
telemetry to validate effects such as chlorine concentration, reservoir level,
or pump state. Rules are limited to packet-level events.

## Validation status

On 9 December 2026, the engine image built with Suricata 7.0.3 and its build
completed the configured `suricata -T` check successfully. Suricata emitted
warnings that the SYN-only rules are disabled in the to-client direction; the
rules are intended for client-to-server SYNs. The offline packet probe passed:
a function-6 request triggered SID 9000202, and a function-3 read did not
trigger a write signature. This does not validate function codes 5, 15, or 16.

The testbed containers are currently up, and the dashboard returned HTTP 200
at `http://127.0.0.1:5000/`. To repeat the checks:

```powershell
python docker_backend.py compose build engine
python docker_backend.py compose up -d
python docker_backend.py compose exec -T engine suricata -T -c /etc/suricata/suricata.yaml -S /var/lib/suricata/rules/ot-rules.rules
python docker_backend.py compose exec -T engine python3 /opt/caveot-tests/ids_offline_rule_probe.py
```

Add positive fixtures for function codes 5, 15, and 16 and negative fixtures
for reads before claiming all four write rules are packet-validated. Thresholds
should be retained as experimental until normal-traffic baselines and
controlled positive/negative tests justify them.

## Sources

- [NIST SP 800-82 Rev. 3, §6.3.2.1 (Network Monitoring)](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-82r3.pdf#page=146)
- [IEC 62443-3-3 catalog entry](https://webstore.iec.ch/en/publication/7033)
- [ISA public mapping of IEC 62443 SR 6.2](https://www.isa.org/documents/d/isa-public/white-paper-iot-security-maturity-model-62443-mappings-for-asset-owners)
- [Suricata 7.0.3 Modbus keywords](https://docs.suricata.io/en/suricata-7.0.3/rules/modbus-keyword.html)
- [Suricata 7.0.3 thresholding keywords](https://docs.suricata.io/en/suricata-7.0.3/rules/thresholding.html)
- [Suricata 7.0.3 rule priority and metadata](https://docs.suricata.io/en/suricata-7.0.3/rules/meta.html#priority)
- [MITRE ATT&CK for ICS T0836: Modify Parameter](https://attack.mitre.org/techniques/T0836/)
