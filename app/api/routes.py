"""
app/api/routes.py
------------------
Flask application factory and REST API route definitions for the NIDS dashboard.

All business logic lives in the NIDS subsystems (AlertSystem, FlowManager, etc.);
this module is solely responsible for HTTP request/response handling.

Endpoints
─────────
GET  /                            → Serve the dashboard HTML
GET  /api/alerts                  → Recent alerts (query: limit, severity)
GET  /api/stats                   → Aggregate stats + storage efficiency
GET  /api/logs                    → Live NIDS log buffer
POST /api/control                 → Monitoring control (start/pause/stop/clear)
GET  /api/top-attackers           → Top source IPs by alert count
GET  /api/timeline                → Per-minute alert timeline
GET  /api/storage                 → Storage efficiency panel data
GET  /api/alerts/export           → CSV export (query: severity)
GET  /api/intelligence            → All 4 trigger tables in one call
GET  /api/intelligence/profiles   → Attacker profiles
GET  /api/intelligence/sessions   → Threat sessions
GET  /api/intelligence/scores     → Threat scores
GET  /api/intelligence/timeline   → Timeline events
"""

import csv
import io
import logging
import time
from collections import deque

from flask import Flask, Response, jsonify, render_template, request  # type: ignore[import]

logger = logging.getLogger("NIDS.api")

# ---------------------------------------------------------------------------
# Shared monitoring state — module-level so app.core.ids can import it.
# Keys: "status" → "running" | "paused" | "stopped"
# ---------------------------------------------------------------------------
monitoring_state: dict = {"status": "running"}


def create_dashboard_app(alert_system, flow_manager=None, detection_engine=None) -> Flask:
    """
    Create and return a configured Flask application instance.

    Args:
        alert_system:     :class:`~app.db.alerts.AlertSystem` instance shared
                          with the IDS main loop.
        flow_manager:     Optional :class:`~app.core.flows.FlowManager` used
                          to report the number of active flows in ``/api/stats``.
        detection_engine: Optional :class:`~app.core.engine.DetectionEngine`
                          (reserved for future stats endpoints).

    Returns:
        A ready-to-run :class:`flask.Flask` application.
    """
    app = Flask(
        __name__,
        template_folder="../templates",
        static_folder="../static",
    )

    # Suppress Flask's noisy default HTTP request log
    logging.getLogger("werkzeug").setLevel(logging.WARNING)

    # -------------------------------------------------------------------
    # Live log buffer — captures NIDS log records for the dashboard feed
    # -------------------------------------------------------------------
    live_logs: deque = deque(maxlen=200)
    start_time: float = time.time()


    class _DashboardLogHandler(logging.Handler):
        """Appends formatted log records to the in-memory dashboard buffer."""

        def emit(self, record: logging.LogRecord) -> None:
            live_logs.append({
                "time":    self.format(record).split("]")[0].split("[")[0].strip(),
                "level":   record.levelname,
                "module":  record.name,
                "message": record.getMessage(),
            })

    _handler = _DashboardLogHandler()
    _handler.setLevel(logging.INFO)
    _handler.setFormatter(logging.Formatter("%(asctime)s"))
    logging.getLogger("NIDS").addHandler(_handler)

    # ===================================================================
    # Routes
    # ===================================================================

    @app.route("/")
    def index():
        """Serve the SENTINEL dashboard UI."""
        return render_template("dashboard.html")

    # -------------------------------------------------------------------
    # Alert endpoints
    # -------------------------------------------------------------------

    @app.route("/api/alerts")
    def api_alerts():
        """
        Return recent alerts from the in-memory ring buffer.

        Query parameters:
            limit    (int, default 100): Maximum number of alerts to return.
            severity (str, optional):   Filter by CRITICAL | ANOMALY | SUSPICIOUS.
        """
        limit    = request.args.get("limit",    100,  type=int)
        severity = request.args.get("severity", None)
        return jsonify(alert_system.get_recent_alerts(limit=limit, severity=severity))

    @app.route("/api/alerts/export")
    def api_alerts_export():
        """
        Stream stored alerts as a CSV download.

        Query parameters:
            severity (str, optional): Limit export to one severity tier.
        """
        severity = request.args.get("severity", None)
        alerts   = alert_system.export_to_csv(severity_filter=severity)

        if not alerts:
            return Response("No alerts to export.", status=204)

        fieldnames = [
            "id", "timestamp", "attack_type", "severity", "threat_category",
            "source_ip", "destination_ip", "destination_port",
            "protocol", "confidence", "flow_duration", "total_packets", "flow_bytes_s",
        ]
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(alerts)

        fname = f"nids_alerts{'_' + severity.lower() if severity else ''}.csv"
        return Response(
            buf.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename={fname}"},
        )

    # -------------------------------------------------------------------
    # Stats
    # -------------------------------------------------------------------

    @app.route("/api/stats")
    def api_stats():
        """Aggregate dashboard statistics including storage efficiency."""
        uptime       = time.time() - start_time
        active_flows = len(flow_manager.flows) if flow_manager else 0
        storage      = alert_system.get_storage_stats()
        sev_summary  = alert_system.get_severity_summary()

        return jsonify({
            "total_alerts":      alert_system.get_total_alerts(),
            "total_flows_seen":  alert_system.get_total_packets_seen(),
            "attack_summary":    alert_system.get_attack_summary(),
            "severity_summary":  sev_summary,
            "active_flows":      active_flows,
            "uptime_seconds":    int(uptime),
            "recent_alerts":     alert_system.get_recent_alerts(limit=50),
            "monitoring_status": monitoring_state["status"],
            "storage":           storage,
        })

    @app.route("/api/storage")
    def api_storage():
        """Return storage efficiency metrics for the storage efficiency panel."""
        return jsonify(alert_system.get_storage_stats())

    # -------------------------------------------------------------------
    # Logs
    # -------------------------------------------------------------------

    @app.route("/api/logs")
    def api_logs():
        """
        Return the most recent NIDS log entries.

        Query parameters:
            limit (int, default 50): Number of entries to return.
        """
        limit = request.args.get("limit", 50, type=int)
        return jsonify(list(live_logs)[-limit:])

    # -------------------------------------------------------------------
    # Control
    # -------------------------------------------------------------------

    @app.route("/api/control", methods=["POST"])
    def api_control():
        """
        Toggle monitoring state or clear stored alerts.

        JSON body:
            ``{"action": "start" | "pause" | "stop" | "clear"}``
        """
        data   = request.get_json(force=True) or {}
        action = data.get("action", "")

        _transitions = {
            "start":  ("running",  "Monitoring STARTED"),
            "stop":   ("stopped",  "Monitoring STOPPED"),
            "pause":  ("paused",   "Monitoring PAUSED"),
        }

        if action in _transitions:
            new_status, log_msg = _transitions[action]
            monitoring_state["status"] = new_status
            logger.info("%s by dashboard user", log_msg)
            return jsonify({"status": new_status, "message": log_msg})

        if action == "clear":
            alert_system.clear_alerts()
            logger.info("Alerts CLEARED by dashboard user")
            return jsonify({"status": monitoring_state["status"], "message": "Alerts cleared"})

        return jsonify({"error": f"Unknown action: {action!r}"}), 400

    # -------------------------------------------------------------------
    # Aggregated views
    # -------------------------------------------------------------------

    @app.route("/api/top-attackers")
    def api_top_attackers():
        """Return top source IPs ordered by total alert count."""
        limit = request.args.get("limit", 10, type=int)
        return jsonify(alert_system.get_top_attackers(limit=limit))

    @app.route("/api/timeline")
    def api_timeline():
        """Return per-minute timeline event data."""
        return jsonify(alert_system.get_timeline_data())

    # -------------------------------------------------------------------
    # Intelligence (trigger-maintained tables)
    # -------------------------------------------------------------------

    @app.route("/api/intelligence")
    def api_intelligence():
        """Combined snapshot of all 4 auto-maintained intelligence tables."""
        return jsonify({
            "profiles": alert_system.get_attacker_profiles(limit=20),
            "sessions": alert_system.get_threat_sessions(limit=30),
            "scores":   alert_system.get_threat_scores(limit=20),
            "timeline": alert_system.get_timeline_events(window_minutes=60),
        })

    @app.route("/api/intelligence/profiles")
    def api_intelligence_profiles():
        """Attacker profiles ordered by alert count descending."""
        limit = request.args.get("limit", 20, type=int)
        return jsonify(alert_system.get_attacker_profiles(limit=limit))

    @app.route("/api/intelligence/sessions")
    def api_intelligence_sessions():
        """Threat sessions ordered by last activity descending."""
        limit = request.args.get("limit", 50, type=int)
        return jsonify(alert_system.get_threat_sessions(limit=limit))

    @app.route("/api/intelligence/scores")
    def api_intelligence_scores():
        """Threat scores ordered by score descending."""
        limit = request.args.get("limit", 20, type=int)
        return jsonify(alert_system.get_threat_scores(limit=limit))

    @app.route("/api/intelligence/timeline")
    def api_intelligence_timeline():
        """Timeline events within the last N minutes."""
        window = request.args.get("window", 60, type=int)
        return jsonify(alert_system.get_timeline_events(window_minutes=window))

    return app
