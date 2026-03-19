# app/dashboard.py

import csv
import io
import time
import logging
from flask import Flask, render_template, jsonify, request, Response
from collections import deque

logger = logging.getLogger("NIDS.dashboard")


def create_dashboard_app(alert_system, flow_manager=None, detection_engine=None):
    """Create and configure the Flask dashboard app."""

    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static"
    )

    # Suppress Flask's default request logging
    log = logging.getLogger("werkzeug")
    log.setLevel(logging.WARNING)

    # Live log buffer (ring buffer of last 200 log lines)
    live_logs = deque(maxlen=200)
    # Start time for uptime tracking
    start_time = time.time()

    # Monitoring state
    monitoring_state = {"status": "running"}  # running | paused | stopped

    # Custom log handler to capture logs into live_logs buffer
    class DashboardLogHandler(logging.Handler):
        def emit(self, record):
            entry = {
                "time": self.format(record).split("]")[0].split("[")[0].strip(),
                "level": record.levelname,
                "module": record.name,
                "message": record.getMessage()
            }
            live_logs.append(entry)

    handler = DashboardLogHandler()
    handler.setLevel(logging.INFO)
    handler.setFormatter(logging.Formatter("%(asctime)s"))
    logging.getLogger("NIDS").addHandler(handler)

    # ── Routes ───────────────────────────────────────────────────────────────

    @app.route("/")
    def index():
        return render_template("dashboard.html")

    @app.route("/api/alerts")
    def api_alerts():
        limit    = request.args.get("limit", 100, type=int)
        severity = request.args.get("severity", None)   # CRITICAL/ANOMALY/SUSPICIOUS
        return jsonify(alert_system.get_recent_alerts(limit=limit, severity=severity))

    @app.route("/api/stats")
    def api_stats():
        uptime       = time.time() - start_time
        active_flows = len(flow_manager.flows) if flow_manager else 0
        storage      = alert_system.get_storage_stats()
        severity_sum = alert_system.get_severity_summary()

        return jsonify({
            "total_alerts":      alert_system.get_total_alerts(),
            "total_flows_seen":  alert_system.get_total_packets_seen(),
            "attack_summary":    alert_system.get_attack_summary(),
            "severity_summary":  severity_sum,
            "active_flows":      active_flows,
            "uptime_seconds":    int(uptime),
            "recent_alerts":     alert_system.get_recent_alerts(limit=50),
            "monitoring_status": monitoring_state["status"],
            "storage":           storage,
        })

    @app.route("/api/logs")
    def api_logs():
        limit = request.args.get("limit", 50, type=int)
        return jsonify(list(live_logs)[-limit:])

    @app.route("/api/control", methods=["POST"])
    def api_control():
        data   = request.get_json(force=True)
        action = data.get("action", "")

        if action == "start":
            monitoring_state["status"] = "running"
            logger.info("Monitoring STARTED by dashboard user")
            return jsonify({"status": "running",  "message": "Monitoring started"})

        elif action == "stop":
            monitoring_state["status"] = "stopped"
            logger.info("Monitoring STOPPED by dashboard user")
            return jsonify({"status": "stopped",  "message": "Monitoring stopped"})

        elif action == "pause":
            monitoring_state["status"] = "paused"
            logger.info("Monitoring PAUSED by dashboard user")
            return jsonify({"status": "paused",   "message": "Monitoring paused"})

        elif action == "clear":
            alert_system.clear_alerts()
            logger.info("Alerts CLEARED by dashboard user")
            return jsonify({"status": monitoring_state["status"], "message": "Alerts cleared"})

        return jsonify({"error": "Unknown action"}), 400

    @app.route("/api/top-attackers")
    def api_top_attackers():
        limit = request.args.get("limit", 10, type=int)
        return jsonify(alert_system.get_top_attackers(limit=limit))

    @app.route("/api/timeline")
    def api_timeline():
        return jsonify(alert_system.get_timeline_data())

    @app.route("/api/storage")
    def api_storage():
        """Returns storage efficiency stats for the dashboard storage panel."""
        return jsonify(alert_system.get_storage_stats())

    @app.route("/api/alerts/export")
    def api_alerts_export():
        severity = request.args.get("severity", None)
        alerts   = alert_system.export_to_csv(severity_filter=severity)

        if not alerts:
            return Response("No alerts to export", status=204)

        output = io.StringIO()
        fieldnames = [
            "id", "timestamp", "attack_type", "severity", "threat_category",
            "source_ip", "destination_ip", "destination_port",
            "protocol", "confidence", "flow_duration", "total_packets", "flow_bytes_s"
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for alert in alerts:
            writer.writerow(alert)

        fname = f"nids_alerts{'_' + severity.lower() if severity else ''}.csv"
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename={fname}"}
        )

    @app.route("/api/intelligence")
    def api_intelligence():
        """Combined intelligence snapshot — all 4 trigger-maintained tables."""
        return jsonify({
            "profiles":  alert_system.get_attacker_profiles(limit=20),
            "sessions":  alert_system.get_threat_sessions(limit=30),
            "scores":    alert_system.get_threat_scores(limit=20),
            "timeline":  alert_system.get_timeline_events(window_minutes=60),
        })

    @app.route("/api/intelligence/profiles")
    def api_intelligence_profiles():
        limit = request.args.get("limit", 20, type=int)
        return jsonify(alert_system.get_attacker_profiles(limit=limit))

    @app.route("/api/intelligence/sessions")
    def api_intelligence_sessions():
        limit = request.args.get("limit", 50, type=int)
        return jsonify(alert_system.get_threat_sessions(limit=limit))

    @app.route("/api/intelligence/scores")
    def api_intelligence_scores():
        limit = request.args.get("limit", 20, type=int)
        return jsonify(alert_system.get_threat_scores(limit=limit))

    @app.route("/api/intelligence/timeline")
    def api_intelligence_timeline():
        window = request.args.get("window", 60, type=int)
        return jsonify(alert_system.get_timeline_events(window_minutes=window))

    return app
