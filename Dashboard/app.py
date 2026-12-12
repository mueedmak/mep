"""
CAVE-OT Dashboard — Flask Application
======================================
Run with: python Dashboard/app.py
Then open: http://localhost:5000
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import subprocess
import threading
import time

from common.pipeline_paths import DB_CONFIG

# Windows consoles default to cp1252, which can't encode the checkmark/warning
# characters used in a few startup print() calls (e.g. policy_api.py's
# "✓ Policy compliance API registered") — that raised UnicodeEncodeError
# and killed the whole app before it ever bound to a port. Force UTF-8 stdout.
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

# Allow importing from Database/ folder
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Database"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Policy_Compliance"))

import psycopg2
import psycopg2.extras
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True
from evidence_api import bp as evidence_blueprint

app.register_blueprint(evidence_blueprint)
from security import install as install_security

install_security(app)
from request_connection import close_connections

app.teardown_appcontext(close_connections)

# ── DB Config ─────────────────────────────────────────────────


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def get_conn():
    """Open a PostgreSQL connection that is closed automatically at the end of the web request."""
    from request_connection import connect

    return connect(DB_CONFIG)


# ─────────────────────────────────────────────────────────────
# PAGE ROUTES
# ─────────────────────────────────────────────────────────────


@app.route("/")
def index():
    """Dashboard home page: plant summary, charts and scan control."""
    return render_template("index.html")


@app.route("/assets")
def assets_page():
    """Assets page: every discovered device with identity, zone and status."""
    return render_template("assets.html")


@app.route("/vulnerabilities")
def vulnerabilities_page():
    """Vulnerabilities page: matched CVEs with their contextual risk scores."""
    return render_template("vulnerabilities.html")


@app.route("/alerts")
def alerts_page():
    """Alerts page: Suricata intrusion alerts with sorting and signature details."""
    return render_template("alerts.html")


@app.route("/policy")
def policy_page():
    """Policy Compliance page: the eight plant rules evaluated per device."""
    return render_template("policy.html")


@app.route("/attack_paths")
def attack_paths_page():
    """Attack Paths page: cheapest routes from IT entry points to critical OT devices."""
    return render_template("attack_paths.html")


@app.route("/remediation")
def remediation_page():
    """Remediation Advisor page: AI-drafted, policy-checked advice awaiting analyst decision."""
    return render_template("remediation.html")


# ─────────────────────────────────────────────────────────────
# API — ATTACK PATHS
# ─────────────────────────────────────────────────────────────


@app.route("/api/attack_paths")
def api_attack_paths():
    """Return every stored attack path (entry, target, hops, cost, highest risk on the path) as
    JSON.
    """
    try:
        conn = get_conn()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("""
            SELECT entry_asset, target_asset, hops, cost, max_risk_on_path,
                   path_json, computed_at
            FROM attack_paths
            ORDER BY cost ASC;
        """)
        rows = [dict(row) for row in cur.fetchall()]
        conn.close()
        for row in rows:
            if row.get("computed_at"):
                row["computed_at"] = row["computed_at"].isoformat()
        return jsonify(rows)
    except ValueError as e:
        return jsonify(error=str(e)), 422
    except psycopg2.Error:
        return jsonify(error="Database unavailable; previous results preserved"), 503
    except Exception:
        return jsonify(error="Unable to complete request"), 500


@app.route("/api/attack_path_nodes")
def api_attack_path_nodes():
    """Return the devices that appear in the attack graph with their zone, criticality and risk,
    for drawing the graph.
    """
    try:
        conn = get_conn()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("""
            SELECT device_name, zone, criticality, vendor, product,
                   risk_score, is_attacked,
                   top_cve_id, top_cve_cvss, top_cve_tier, top_cve_desc,
                   ssvc_decision, score_basis, updated_at
            FROM attack_path_nodes WHERE device_name IN (SELECT device_type FROM assets);
        """)
        rows = {node_row["device_name"]: dict(node_row) for node_row in cur.fetchall()}
        conn.close()
        # Prefer descriptions already preserved in the current complete cycle.
        # This also covers Cisco/Dell CVEs retrieved from the general corpus.
        try:
            from common.pipeline_paths import RUNTIME_FOLDER
            from common.snapshot_io import load_cycle

            _, payload = load_cycle(RUNTIME_FOLDER)
            descriptions = {
                c["cve_id"]: c["description"]
                for device in payload["risk_scored_results.json"].get("devices", [])
                for c in device.get("cves", [])
                if isinstance(c.get("description"), str) and c["description"].strip()
            }
            for row in rows.values():
                if not row.get("top_cve_desc"):
                    row["top_cve_desc"] = descriptions.get(row.get("top_cve_id"))
        except (OSError, ValueError, KeyError):
            pass  # Missing description remains explicit; no invented text.
        for node_row in rows.values():
            del node_row["device_name"]
            if node_row.get("updated_at"):
                node_row["updated_at"] = node_row["updated_at"].isoformat()
        return jsonify(rows)
    except ValueError as e:
        return jsonify(error=str(e)), 422
    except psycopg2.Error:
        return jsonify(error="Database unavailable; previous results preserved"), 503
    except Exception:
        return jsonify(error="Unable to complete request"), 500


# ─────────────────────────────────────────────────────────────
# API — DASHBOARD SUMMARY
# ─────────────────────────────────────────────────────────────


@app.route("/api/summary")
def api_summary():
    """Return the headline numbers for the home page: device, CVE, alert and risk-tier counts and
    the last sync time.
    """
    try:
        conn = get_conn()
        cur = conn.cursor()

        cur.execute("SELECT COUNT(*) FROM assets;")
        total_assets = cur.fetchone()[0]

        cur.execute(
            "SELECT COUNT(*) FROM assets WHERE status = 'ACTIVE' AND last_seen >= NOW()-INTERVAL '3 minutes';"
        )
        active_assets = cur.fetchone()[0]
        monitoring_running = _scan_running()
        if not monitoring_running:
            active_assets = 0

        # Show saved candidate/confirmed findings in both live and historical mode.
        # Device availability is represented separately, without discarding history.
        cur.execute("""
            SELECT COUNT(*) FROM vulnerabilities v
            JOIN assets a ON a.id = v.asset_id WHERE v.applicability IN ('CONFIRMED','POTENTIAL');
        """)
        total_cves = cur.fetchone()[0]

        # CISA SSVC decisions (risk_scoring/standards_priority.py) replace the old risk tiers.
        from risk_scoring.standards_findings import decision_counts, load_findings

        findings = load_findings(conn)
        decisions = decision_counts(findings)
        kev_details = [
            {
                "cve_id": f["cve_id"],
                "decision": f["standards"].get("decision"),
                "vendor": f["vendor"],
                "product": f["product"],
                "ip": f["ip"],
                "device_type": f["device_type"],
            }
            for f in findings
            if f["kev"]
        ][:5]
        kev_cves = sum(1 for f in findings if f["kev"])

        cur.execute("""
            SELECT COALESCE(SUM(al.alert_count), 0) FROM alerts al
            JOIN assets a ON a.id = al.asset_id WHERE TRUE;
        """)
        total_alerts = int(cur.fetchone()[0])

        cur.execute("""
            SELECT COALESCE(SUM(al.alert_count), 0) FROM alerts al
            JOIN assets a ON a.id = al.asset_id
            WHERE al.is_active_attack = TRUE;
        """)
        active_attacks = int(cur.fetchone()[0])

        cur.execute("""
            SELECT COUNT(*) FROM assets a
            WHERE a.is_anomalous = TRUE;
        """)
        anomalous_assets = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM vulnerabilities WHERE applicability='CONFIRMED';")
        confirmed_cves = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM vulnerabilities WHERE applicability='POTENTIAL';")
        potential_cves = cur.fetchone()[0]
        cur.execute(
            "SELECT COUNT(DISTINCT al.asset_id) FROM alerts al JOIN assets a ON a.id=al.asset_id WHERE al.alert_count>0;"
        )
        affected_assets = cur.fetchone()[0]
        conn.close()
        return jsonify(
            {
                "monitoring_running": monitoring_running,
                "data_mode": "LIVE" if monitoring_running else "HISTORICAL",
                "total_assets": total_assets,
                "active_assets": active_assets,
                "inactive_assets": total_assets - active_assets if monitoring_running else 0,
                "not_monitored_assets": 0 if monitoring_running else total_assets,
                "total_cves": total_cves,
                "confirmed_cves": confirmed_cves,
                "potential_cves": potential_cves,
                "decisions": decisions,
                "kev_cves": kev_cves,
                "kev_details": kev_details,
                "total_alerts": total_alerts,
                "affected_assets": affected_assets,
                "active_attacks": active_attacks,
                "anomalous_assets": anomalous_assets,
            }
        )
    except ValueError as e:
        return jsonify(error=str(e)), 422
    except psycopg2.Error:
        return jsonify(error="Database unavailable; previous results preserved"), 503
    except Exception:
        return jsonify(error="Unable to complete request"), 500


# ─────────────────────────────────────────────────────────────
# API — ASSETS
# ─────────────────────────────────────────────────────────────


@app.route("/api/assets")
def api_assets():
    """Return all devices with their identity, zone, status and CVE counts as JSON."""
    try:
        conn = get_conn()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("""
            SELECT
                a.*, (a.last_seen >= NOW()-INTERVAL '3 minutes') AS observed_recently,
                COUNT(v.id) AS total_cves,
                COUNT(CASE WHEN v.risk_tier = 'CRITICAL' THEN 1 END) AS critical_cves,
                COUNT(CASE WHEN v.risk_tier = 'HIGH' THEN 1 END) AS high_cves,
                MAX(v.risk_score) AS max_risk_score
            FROM assets a
            LEFT JOIN vulnerabilities v ON v.asset_id = a.id
                AND v.applicability IN ('CONFIRMED','POTENTIAL')
            GROUP BY a.id
            ORDER BY max_risk_score DESC NULLS LAST;
        """)
        from monitoring_view import asset_view

        running = _scan_running()
        rows = [asset_view(row, running) for row in cur.fetchall()]
        conn.close()
        # Convert datetime to string
        for row in rows:
            for k in ["first_seen", "last_seen"]:
                if row.get(k):
                    row[k] = row[k].strftime("%Y-%m-%d %H:%M:%S")
        return jsonify(rows)
    except ValueError as e:
        return jsonify(error=str(e)), 422
    except psycopg2.Error:
        return jsonify(error="Database unavailable; previous results preserved"), 503
    except Exception:
        return jsonify(error="Unable to complete request"), 500


@app.route("/api/assets/<int:asset_id>/cves")
def api_asset_cves(asset_id):
    """Return the CVEs matched to one device, highest risk first."""
    try:
        conn = get_conn()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute(
            """
            SELECT v.*, a.vendor, a.product, a.ip, a.device_type
            FROM vulnerabilities v
            JOIN assets a ON a.id = v.asset_id
            WHERE v.asset_id = %s AND v.applicability IN ('CONFIRMED','POTENTIAL')
            ORDER BY COALESCE(v.priority_total,v.risk_score) DESC;
        """,
            (asset_id,),
        )
        rows = [dict(row) for row in cur.fetchall()]
        conn.close()
        for row in rows:
            for k in ["discovered_at", "updated_at"]:
                if row.get(k):
                    row[k] = row[k].strftime("%Y-%m-%d %H:%M:%S")
        return jsonify(rows)
    except ValueError as e:
        return jsonify(error=str(e)), 422
    except psycopg2.Error:
        return jsonify(error="Database unavailable; previous results preserved"), 503
    except Exception:
        return jsonify(error="Unable to complete request"), 500


# ─────────────────────────────────────────────────────────────
# API — VULNERABILITIES
# ─────────────────────────────────────────────────────────────


@app.route("/api/vulnerabilities")
def api_vulnerabilities():
    """Return matched CVEs, optionally filtered by risk tier, limited to a safe maximum number of
    rows. Each row also carries the standards-only assessment (CISA SSVC decision,
    FIPS 199 CVSS Environmental score) under "standards"; order=standards sorts by it.
    """
    try:
        tier = request.args.get("tier", "")
        order = request.args.get("order", "risk")
        if order not in ("risk", "standards"):
            return jsonify(error="order must be risk or standards"), 422
        try:
            limit = int(request.args.get("limit", 200))
        except ValueError:
            return jsonify(error="limit must be an integer"), 422
        if not 1 <= limit <= 1000:
            return jsonify(error="limit must be between 1 and 1000"), 422
        if tier and tier not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            return jsonify(error="Invalid risk tier"), 422
        conn = get_conn()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)

        # NOT_AFFECTED rows stay in the database as evidence but are not findings.
        where = "WHERE v.applicability IN ('CONFIRMED','POTENTIAL')" + (
            " AND v.risk_tier = %s" if tier else ""
        )
        # Standards order is computed in Python, so read every finding before limiting.
        sql_limit = 1000 if order == "standards" else limit
        params = (tier, sql_limit) if tier else (sql_limit,)

        cur.execute(
            f"""
            SELECT
                v.id, v.cve_id, v.cvss, v.epss, v.kev,
                v.risk_score, v.risk_tier, v.applicability, v.applicability_evidence, v.score_version,
                v.risk_evidence,v.priority_total,
                v.c_impact, v.i_impact, v.a_impact,
                v.discovered_at,
                a.ip, a.port, a.vendor, a.product,
                a.device_type, a.zone, a.status AS asset_status,
                a.criticality, a.is_anomalous,
                s.record->>'cvss_vector' AS cvss_vector,
                s.record->'references' AS nvd_references
            FROM vulnerabilities v
            JOIN assets a ON a.id = v.asset_id
            LEFT JOIN cve_source_records s ON s.cve_id = v.cve_id
            {where}
            ORDER BY COALESCE(v.priority_total,v.risk_score) DESC
            LIMIT %s;
        """,
            params,
        )
        rows = [dict(row) for row in cur.fetchall()]
        conn.close()
        for row in rows:
            if row.get("discovered_at"):
                row["discovered_at"] = row["discovered_at"].strftime("%Y-%m-%d %H:%M:%S")
            row["kev"] = bool(row["kev"])
        from risk_scoring.standards_findings import attach_standards
        from risk_scoring.standards_priority import current_profile, sort_rows

        profile = current_profile()
        for row in rows:
            attach_standards(row, profile)
        if order == "standards":
            rows = sort_rows(rows)[:limit]
        return jsonify(rows)
    except ValueError as e:
        return jsonify(error=str(e)), 422
    except psycopg2.Error:
        return jsonify(error="Database unavailable; previous results preserved"), 503
    except Exception:
        return jsonify(error="Unable to complete request"), 500


# ─────────────────────────────────────────────────────────────
# API — ALERTS
# ─────────────────────────────────────────────────────────────


@app.route("/api/alerts/rules")
def api_alert_rules():
    """Suricata rules behind alert messages: active file plus retired archive."""
    from ids_rules import catalog

    try:
        return jsonify(catalog())
    except (OSError, UnicodeDecodeError):
        return jsonify(error="Rule files unavailable"), 503


@app.route("/api/alerts")
def api_alerts():
    """Return recent intrusion alerts joined with the device they targeted."""
    try:
        conn = get_conn()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("""
            SELECT al.*, a.ip, a.port AS asset_port, a.vendor, a.product, a.zone, a.device_type
            FROM alerts al
            JOIN assets a ON a.id = al.asset_id
            ORDER BY al.detected_at DESC
            LIMIT 100;
        """)
        rows = [dict(row) for row in cur.fetchall()]
        conn.close()
        for row in rows:
            if row.get("detected_at"):
                row["detected_at"] = row["detected_at"].strftime("%Y-%m-%d %H:%M:%S")
        return jsonify(rows)
    except ValueError as e:
        return jsonify(error=str(e)), 422
    except psycopg2.Error:
        return jsonify(error="Database unavailable; previous results preserved"), 503
    except Exception:
        return jsonify(error="Unable to complete request"), 500


# ─────────────────────────────────────────────────────────────
# API — CHART DATA
# ─────────────────────────────────────────────────────────────


@app.route("/api/charts/cves_per_device")
def chart_cves_per_device():
    """Chart data: number of CVEs per device, split by CISA SSVC decision."""
    try:
        conn = get_conn()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("""
            SELECT a.id, a.vendor || ' ' || a.product AS device,
                   a.device_type, a.vendor, a.product
            FROM assets a
        """)
        devices = {r["id"]: dict(r, total=0, act=0, attend=0, track_star=0, track=0, needs_rating=0)
                   for r in cur.fetchall()}
        from risk_scoring.standards_findings import load_findings

        keys = {"Act": "act", "Attend": "attend", "Track*": "track_star", "Track": "track"}
        for finding in load_findings(conn):
            device = devices.get(finding["asset_id"])
            if device is None:
                continue
            device["total"] += 1
            device[keys.get(finding["standards"].get("decision"), "needs_rating")] += 1
        conn.close()
        rows = sorted(devices.values(), key=lambda d: (-d["total"], d["device"] or ""))
        for row in rows:
            del row["id"]
        return jsonify(rows)
    except ValueError as e:
        return jsonify(error=str(e)), 422
    except psycopg2.Error:
        return jsonify(error="Database unavailable; previous results preserved"), 503
    except Exception:
        return jsonify(error="Unable to complete request"), 500


@app.route("/api/charts/decision_distribution")
def chart_decision_distribution():
    """Chart data: how many findings have each CISA SSVC decision."""
    try:
        conn = get_conn()
        from risk_scoring.standards_findings import decision_counts, load_findings

        counts = decision_counts(load_findings(conn))
        conn.close()
        return jsonify([{"decision": k, "count": v} for k, v in counts.items() if v])
    except ValueError as e:
        return jsonify(error=str(e)), 422
    except psycopg2.Error:
        return jsonify(error="Database unavailable; previous results preserved"), 503
    except Exception:
        return jsonify(error="Unable to complete request"), 500


@app.route("/api/charts/cvss_distribution")
def chart_cvss_distribution():
    """Chart data: how many findings fall in each CVSS score band."""
    try:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("""
            SELECT
                CASE
                    WHEN v.cvss >= 9.0 THEN '9-10 Critical'
                    WHEN v.cvss >= 7.0 THEN '7-9 High'
                    WHEN v.cvss >= 4.0 THEN '4-7 Medium'
                    ELSE '0-4 Low'
                END AS range,
                COUNT(*) AS count
            FROM vulnerabilities v
            JOIN assets a ON a.id = v.asset_id
            WHERE v.applicability IN ('CONFIRMED','POTENTIAL')
            GROUP BY range
            ORDER BY MIN(v.cvss) DESC;
        """)
        rows = cur.fetchall()
        conn.close()
        return jsonify([{"range": r[0], "count": r[1]} for r in rows])
    except ValueError as e:
        return jsonify(error=str(e)), 422
    except psycopg2.Error:
        return jsonify(error="Database unavailable; previous results preserved"), 503
    except Exception:
        return jsonify(error="Unable to complete request"), 500


@app.route("/api/charts/zone_risk")
def chart_zone_risk():
    """Chart data per network zone: findings, Act/Attend findings, and the highest
    CVSS v3.1 Environmental severity (FIPS 199 requirements) in that zone."""
    try:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("SELECT DISTINCT zone FROM assets")
        zones = {z: {"zone": z, "total_cves": 0, "act_attend": 0, "max_severity": None}
                 for (z,) in cur.fetchall()}
        from risk_scoring.standards_findings import load_findings

        for finding in load_findings(conn):
            zone = zones.setdefault(finding["zone"], {"zone": finding["zone"], "total_cves": 0,
                                                      "act_attend": 0, "max_severity": None})
            zone["total_cves"] += 1
            result = finding["standards"]
            if result.get("decision") in ("Act", "Attend"):
                zone["act_attend"] += 1
            if result.get("severity") is not None:
                zone["max_severity"] = max(zone["max_severity"] or 0, result["severity"])
        conn.close()
        return jsonify(sorted(zones.values(), key=lambda z: z["zone"] or ""))
    except ValueError as e:
        return jsonify(error=str(e)), 422
    except psycopg2.Error:
        return jsonify(error="Database unavailable; previous results preserved"), 503
    except Exception:
        return jsonify(error="Unable to complete request"), 500


# ─────────────────────────────────────────────────────────────
# API — PIPELINE TRIGGER (Docker passive-scan control)
# ─────────────────────────────────────────────────────────────

DOCKER_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docker")


def _scan_running():
    """Return True if the passive monitoring containers are currently running."""
    from monitoring_view import scan_running

    return scan_running()


def _docker_daemon_ready():
    """True if the Docker daemon is reachable (Docker Desktop fully started, not just launched)."""
    try:
        result = subprocess.run(
            __import__("monitoring.docker_backend", fromlist=["command"]).command("info"), capture_output=True, timeout=10
        )
        return result.returncode == 0
    except Exception:
        return False


def _find_docker_desktop_exe():
    """Return the path of the Docker Desktop program if it is installed in a standard location,
    otherwise None.
    """
    for path in (
        os.path.expandvars(r"%ProgramFiles%\Docker\Docker\Docker Desktop.exe"),
        os.path.expandvars(r"%LocalAppData%\Docker\Docker Desktop.exe"),
        r"C:\Program Files\Docker\Docker\Docker Desktop.exe",
    ):
        if os.path.isfile(path):
            return path
    return None


def _ensure_docker_desktop_and_start():
    """Start the configured backend and raise actionable failures to the controller."""
    from monitoring.docker_backend import command, prepare, settings

    if not _docker_daemon_ready():
        if settings()[0] == "wsl":
            prepare()
        else:
            exe = _find_docker_desktop_exe()
            if not exe:
                raise RuntimeError(
                    "Docker is unavailable. Start your configured container engine and retry."
                )
            subprocess.Popen([exe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 150
        while not _docker_daemon_ready():
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    "Container engine did not become ready. Check Docker/WSL and retry."
                )
            time.sleep(3)
    result = subprocess.run(
        command("compose", "up", "-d", "--build"),
        cwd=DOCKER_DIR,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
    )
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout or "Container startup failed")[-2000:])
    # Invalidate the short status cache after changing container state.
    import monitoring_view

    monitoring_view._expires = 0
    if not _scan_running():
        raise RuntimeError(
            "Monitoring container exited during startup. Check engine logs and retry."
        )


_scan_lock = threading.Lock()
_scan_operation = {"state": "IDLE", "message": "", "error": None}


def _scan_worker(action):
    """Background job behind the Start/Stop Passive Scan button: starts or stops the Docker
    monitoring stack and records the outcome.
    """
    try:
        if action == "start":
            _ensure_docker_desktop_and_start()
        else:
            from monitoring.docker_backend import command, release_keeper

            result = subprocess.run(
                command("compose", "down"),
                cwd=DOCKER_DIR,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            if result.returncode:
                raise RuntimeError(
                    (result.stderr or result.stdout or "Container shutdown failed")[-2000:]
                )
            release_keeper()
        import monitoring_view

        monitoring_view._expires = 0
        with _scan_lock:
            _scan_operation.update(
                state="IDLE",
                message="Monitoring started." if action == "start" else "Monitoring stopped.",
                error=None,
            )
    except Exception as exc:
        message = str(exc) or type(exc).__name__
        print("[scan] " + action + " failed: " + message)
        with _scan_lock:
            _scan_operation.update(state="FAILED", message=message, error=message)


@app.route("/api/scan/status")
def api_scan_status():
    """Return whether passive monitoring is running, starting, stopping or stopped."""
    with _scan_lock:
        operation = dict(_scan_operation)
    running = _scan_running()
    if operation["state"] == "IDLE":
        operation["state"] = "RUNNING" if running else "STOPPED"
    return jsonify(
        running=running, busy=operation["state"] in ("STARTING", "STOPPING"), **operation
    )


def _request_scan_action(action):
    """Start a scan start/stop job unless one is already in progress."""
    with _scan_lock:
        if _scan_operation["state"] in ("STARTING", "STOPPING"):
            return jsonify(
                success=False, message="A monitoring operation is already in progress."
            ), 409
        _scan_operation.update(
            state="STARTING" if action == "start" else "STOPPING",
            error=None,
            message="Building and starting monitoring..."
            if action == "start"
            else "Stopping monitoring...",
        )
    try:
        threading.Thread(target=_scan_worker, args=(action,), daemon=True).start()
    except Exception as exc:
        with _scan_lock:
            _scan_operation.update(state="FAILED", error=str(exc), message=str(exc))
        return jsonify(success=False, message=str(exc)), 500
    return jsonify(success=True, message="Monitoring operation accepted."), 202


@app.route("/api/scan/start", methods=["POST"])
def api_scan_start():
    """Start passive monitoring (the Docker engine and simulated plant)."""
    return _request_scan_action("start")


@app.route("/api/scan/stop", methods=["POST"])
def api_scan_stop():
    """Stop passive monitoring."""
    return _request_scan_action("stop")


# ─────────────────────────────────────────────────────────────
# API — PIPELINE (DB sync trigger)
# ─────────────────────────────────────────────────────────────


@app.route("/api/pipeline/run", methods=["POST"])
def api_pipeline_run():
    """Trigger sync_db.py and return its output line by line."""
    try:
        sync_script = os.path.join(BASE_DIR, "Database", "sync_db.py")
        if not os.path.exists(sync_script):
            return jsonify({"success": False, "output": ["ERROR: sync_db.py not found"]}), 500

        result = subprocess.run(
            [sys.executable, sync_script], capture_output=True, text=True, timeout=120, cwd=BASE_DIR
        )

        lines = []
        if result.stdout:
            lines += result.stdout.splitlines()
        if result.stderr:
            lines += [f"[stderr] {line}" for line in result.stderr.splitlines() if line.strip()]

        success = result.returncode == 0
        return jsonify({"success": success, "output": lines, "returncode": result.returncode})

    except subprocess.TimeoutExpired:
        return jsonify({"success": False, "output": ["ERROR: sync timed out after 120s"]}), 500
    except Exception as e:
        return jsonify({"success": False, "output": [f"ERROR: {str(e)}"]}), 500


# ─────────────────────────────────────────────────────────────
# POLICY COMPLIANCE API REGISTRATION
# ─────────────────────────────────────────────────────────────

try:
    from policy_api import register_policy_api

    register_policy_api(app)
    print("✓ Policy compliance API registered")
except ImportError as e:
    print(f"⚠ Policy API not available: {e}")
except Exception as e:
    print(f"⚠ Failed to register policy API: {e}")

# ─────────────────────────────────────────────────────────────
# REMEDIATION ADVISOR API REGISTRATION
# ─────────────────────────────────────────────────────────────

try:
    from remediation_api import register_remediation_api

    register_remediation_api(app)
    print("✓ Remediation advisor API registered")
except ImportError as e:
    print(f"⚠ Remediation advisor API not available: {e}")
except Exception as e:
    print(f"⚠ Failed to register remediation advisor API: {e}")


def _start_automated_background_services():
    """
    Background services started on Dashboard launch:
    1. Runs initial sync_db.py to ingest existing JSON files into PostgreSQL immediately.
    2. Launches file_watcher.py in background so any new/modified JSON files are auto-synced to DB.

    NOTE: Docker is NOT started automatically. Use the "Start Passive Scan" button
    on the dashboard to start the Docker container stack manually.
    """
    # Versioned evidence migration runs before any ingest.
    migration = subprocess.run(
        [sys.executable, os.path.join(BASE_DIR, "Database", "migrate_audit_fixes.py")],
        capture_output=True,
        text=True,
    )
    if migration.returncode:
        print("Database migration failed: " + migration.stderr)
        return
    # 1. Initial DB sync
    try:
        sync_script = os.path.join(BASE_DIR, "Database", "sync_db.py")
        print("  [Auto-Start] Running initial Database sync...")
        subprocess.run([sys.executable, sync_script], capture_output=True, text=True)
        print(
            "✓ [Auto-Start] Initial Database sync attempted; watcher retries until a complete snapshot is available"
        )
    except Exception as e:
        print(f"⚠ [Auto-Start] Initial DB sync warning: {e}")

    # 1b. Ensure remediation tables exist (idempotent — safe to run every time)
    try:
        remediation_setup = os.path.join(BASE_DIR, "Database", "db_remediation_setup.py")
        if os.path.exists(remediation_setup):
            subprocess.run([sys.executable, remediation_setup], capture_output=True, text=True)
            print("✓ [Auto-Start] Remediation tables verified")
    except Exception as e:
        print(f"⚠ [Auto-Start] Remediation table setup warning: {e}")

    # 2. Launch file_watcher.py in background if not already running
    try:
        file_watcher_script = os.path.join(BASE_DIR, "Database", "file_watcher.py")
        if os.path.exists(file_watcher_script):
            from background_services import start as start_services

            start_services()
            print("✓ [Auto-Start] File Watcher background process active")
    except Exception as e:
        print(f"⚠ [Auto-Start] Could not launch File Watcher: {e}")

    # 3. Keep NVD source records current (daily, paced for NVD rate limits).
    try:
        import psycopg2

        from Remediation.source_refresh import start_daily

        if start_daily(lambda: psycopg2.connect(**DB_CONFIG)):
            print("✓ [Auto-Start] Daily NVD source refresh scheduled")
    except Exception as e:
        print(f"⚠ [Auto-Start] NVD source refresh not scheduled: {e}")

    print(
        "  [Auto-Start] Monitoring is not started automatically — use 'Start Passive Scan' on the dashboard if it is not already running."
    )


def serve_dashboard():
    """Start the dashboard web server on port 5000, with its background services (database sync,
    file watcher, NVD refresh).
    """
    if app.config["AUTH_REQUIRED"]:
        from security import bootstrap

        bootstrap(app)
    print("=" * 55)
    print("  CAVE-OT Dashboard")
    print("  http://localhost:5000")
    print("=" * 55)

    # Avoid duplicate background thread spawning when Werkzeug reloader is active
    if os.environ.get("WERKZEUG_RUN_MAIN") == "true" or not app.debug:
        _start_automated_background_services()

    app.run(debug=False, host=os.environ.get("CAVE_OT_BIND", "127.0.0.1"), port=5000)


if __name__ == "__main__":
    from process_lock import single_dashboard

    with single_dashboard():
        serve_dashboard()
