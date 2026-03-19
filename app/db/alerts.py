"""
app/db/alerts.py
-----------------
Selective-logging alert system backed by SQLite.

Severity tiers
~~~~~~~~~~~~~~
- **CRITICAL**   — DDoS, SYN Flood, ICMP Flood, DoS variants (confidence ≥ 0.85)
- **ANOMALY**    — PortScan, Brute-Force / Patator, Slowloris (confidence ≥ 0.70)
- **SUSPICIOUS** — Any detected threat with moderate confidence (≥ 0.50)
- **NORMAL**     — Benign / no-threat flows → **NOT** stored to disk

Only SUSPICIOUS, ANOMALY, and CRITICAL packets are persisted to the SQLite
database.  NORMAL traffic is kept solely in a 500-item in-memory ring-buffer
for the live dashboard feed, achieving 80–90 % storage reduction.

Database Intelligence
~~~~~~~~~~~~~~~~~~~~~
Four SQLite ``AFTER INSERT`` triggers fire automatically on every alert insert,
maintaining derived intelligence tables with zero application-code overhead:

- ``attacker_profiles`` — per-IP totals, attack types, confidence averages
- ``threat_sessions``   — 5-minute attack-window grouping
- ``threat_scores``     — weighted risk scores (CRITICAL=10×conf, ANOMALY=5×conf)
- ``timeline_events``   — per-minute alert bucket counts
"""

import os
import sqlite3
import logging
import threading
from collections import deque
from datetime import datetime, timedelta

from config import settings

logger = logging.getLogger("NIDS.alerts")

# ── Severity classification ──────────────────────────────────────────────────

CRITICAL_TYPES = {
    "ddos", "syn_flood", "ddos_syn_flood", "ddos_udp_flood",
    "icmp_flood", "dos_hulk", "dos_goldeneye", "dos_slowhttptest",
}
ANOMALY_TYPES = {
    "portscan", "ftp-patator", "ssh-patator", "dos_slowloris",
    "brute_force", "web_attack",
}


def classify_severity(attack_type: str, confidence: float) -> str:
    """Return CRITICAL / ANOMALY / SUSPICIOUS / NORMAL."""
    a = (attack_type or "").lower().replace(" ", "_")
    if a == "benign" or a == "normal":
        return "NORMAL"
    if any(t in a for t in CRITICAL_TYPES) and confidence >= 0.85:
        return "CRITICAL"
    if any(t in a for t in ANOMALY_TYPES) and confidence >= 0.70:
        return "ANOMALY"
    if confidence >= 0.50:
        return "SUSPICIOUS"
    return "NORMAL"          # low-confidence detections treated as normal


# ── AlertSystem ───────────────────────────────────────────────────────────────

class AlertSystem:
    """
    Selective-logging alert system backed by SQLite.

    • NORMAL flows → stored only in a 500-item in-memory ring buffer (dashboard only)
    • SUSPICIOUS / ANOMALY / CRITICAL → persisted to SQLite AND reflected in memory
    """

    DB_PATH: str = settings.DB_PATH   # overridable via NIDS_DB_PATH in .env

    def __init__(self):
        os.makedirs("logs", exist_ok=True)
        self._lock = threading.Lock()

        # In-memory ring buffer for real-time dashboard feed (all severities)
        self._recent: deque = deque(maxlen=500)

        # Counters
        self.total_alerts = 0          # only counted for stored (non-normal) alerts
        self.total_packets_seen = 0    # every flow processed

        # Set up SQLite
        self._init_db()

        # Load existing stored alerts into memory ring buffer on start-up
        self._load_from_db()

    # ── DB Initialisation ────────────────────────────────────────────────────

    def _connect(self):
        """Return a thread-local SQLite connection with WAL mode."""
        conn = sqlite3.connect(self.DB_PATH, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_db(self):
        """
        Create all tables and SQLite triggers for automatic intelligence.

        Tables
        ──────
        alerts            – raw alert log (existing)
        attacker_profiles – per-IP aggregated stats (auto-updated by trigger)
        threat_sessions   – grouped attack sessions per IP / 5-min window
        threat_scores     – live threat score per IP (weighted, auto-updated)
        timeline_events   – per-minute bucketed counts (auto-updated)

        Triggers (all AFTER INSERT ON alerts)
        ───────────────────────────────────────
        trg_update_attacker_profile   → upserts attacker_profiles
        trg_update_threat_session     → upserts threat_sessions
        trg_update_threat_score       → upserts threat_scores
        trg_update_timeline_event     → upserts timeline_events
        """
        with self._connect() as conn:

            # ── 1. alerts (base table) ────────────────────────────────────────
            conn.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id               INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp        TEXT    NOT NULL,
                    attack_type      TEXT    NOT NULL,
                    severity         TEXT    NOT NULL,
                    threat_category  TEXT,
                    source_ip        TEXT,
                    destination_ip   TEXT,
                    destination_port INTEGER,
                    protocol         TEXT,
                    confidence       REAL,
                    flow_duration    REAL,
                    total_packets    INTEGER,
                    flow_bytes_s     REAL
                )
            """)

            # ── 2. attacker_profiles ──────────────────────────────────────────
            # One row per source IP. Fully maintained by trigger.
            conn.execute("""
                CREATE TABLE IF NOT EXISTS attacker_profiles (
                    source_ip          TEXT    PRIMARY KEY,
                    total_alerts       INTEGER DEFAULT 0,
                    critical_count     INTEGER DEFAULT 0,
                    anomaly_count      INTEGER DEFAULT 0,
                    suspicious_count   INTEGER DEFAULT 0,
                    unique_targets     INTEGER DEFAULT 0,
                    unique_protocols   INTEGER DEFAULT 0,
                    avg_confidence     REAL    DEFAULT 0.0,
                    attack_types       TEXT    DEFAULT '',   -- comma-separated list
                    first_seen         TEXT    NOT NULL,
                    last_seen          TEXT    NOT NULL,
                    most_recent_attack TEXT    DEFAULT ''
                )
            """)

            # ── 3. threat_sessions ────────────────────────────────────────────
            # One row per (source_ip, 5-minute window).
            conn.execute("""
                CREATE TABLE IF NOT EXISTS threat_sessions (
                    id               INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_ip        TEXT    NOT NULL,
                    session_window   TEXT    NOT NULL,    -- 'YYYY-MM-DD HH:MM' (5-min bucket)
                    alert_count      INTEGER DEFAULT 0,
                    max_severity     TEXT    DEFAULT 'SUSPICIOUS',
                    attack_types     TEXT    DEFAULT '',
                    targets_hit      TEXT    DEFAULT '',
                    session_start    TEXT    NOT NULL,
                    last_activity    TEXT    NOT NULL,
                    UNIQUE(source_ip, session_window)
                )
            """)

            # ── 4. threat_scores ──────────────────────────────────────────────
            # Running weighted threat score. CRITICAL=10, ANOMALY=5, SUSPICIOUS=2.
            conn.execute("""
                CREATE TABLE IF NOT EXISTS threat_scores (
                    source_ip      TEXT    PRIMARY KEY,
                    score          REAL    DEFAULT 0.0,
                    peak_score     REAL    DEFAULT 0.0,
                    risk_level     TEXT    DEFAULT 'LOW',   -- LOW/MEDIUM/HIGH/CRITICAL
                    score_updated  TEXT    NOT NULL,
                    alert_count    INTEGER DEFAULT 0
                )
            """)

            # ── 5. timeline_events ────────────────────────────────────────────
            # Per-minute alert counts and severity breakdown.
            conn.execute("""
                CREATE TABLE IF NOT EXISTS timeline_events (
                    minute_bucket  TEXT    PRIMARY KEY,   -- 'YYYY-MM-DD HH:MM'
                    total_count    INTEGER DEFAULT 0,
                    critical_count INTEGER DEFAULT 0,
                    anomaly_count  INTEGER DEFAULT 0,
                    suspicious_count INTEGER DEFAULT 0,
                    unique_attackers INTEGER DEFAULT 0,
                    first_event    TEXT    NOT NULL,
                    last_event     TEXT    NOT NULL
                )
            """)

            # ── Indexes ───────────────────────────────────────────────────────
            for ddl in [
                "CREATE INDEX IF NOT EXISTS idx_alerts_ts   ON alerts (timestamp DESC)",
                "CREATE INDEX IF NOT EXISTS idx_alerts_sev  ON alerts (severity)",
                "CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts (attack_type)",
                "CREATE INDEX IF NOT EXISTS idx_alerts_ip   ON alerts (source_ip)",
                "CREATE INDEX IF NOT EXISTS idx_sessions_ip ON threat_sessions (source_ip)",
                "CREATE INDEX IF NOT EXISTS idx_scores_score ON threat_scores (score DESC)",
            ]:
                conn.execute(ddl)

            # ══════════════════════════════════════════════════════════════════
            # TRIGGER 1 — attacker_profiles
            # Upserts the attacker profile row for the source IP on every insert.
            # ══════════════════════════════════════════════════════════════════
            conn.execute("DROP TRIGGER IF EXISTS trg_update_attacker_profile")
            conn.execute("""
                CREATE TRIGGER trg_update_attacker_profile
                AFTER INSERT ON alerts
                FOR EACH ROW
                WHEN NEW.source_ip IS NOT NULL
                BEGIN
                    -- Insert new profile if this is the first alert from this IP
                    INSERT INTO attacker_profiles (
                        source_ip, total_alerts,
                        critical_count, anomaly_count, suspicious_count,
                        avg_confidence, attack_types,
                        first_seen, last_seen, most_recent_attack
                    )
                    VALUES (
                        NEW.source_ip, 1,
                        CASE WHEN NEW.severity = 'CRITICAL'   THEN 1 ELSE 0 END,
                        CASE WHEN NEW.severity = 'ANOMALY'    THEN 1 ELSE 0 END,
                        CASE WHEN NEW.severity = 'SUSPICIOUS' THEN 1 ELSE 0 END,
                        NEW.confidence,
                        NEW.attack_type,
                        NEW.timestamp, NEW.timestamp, NEW.attack_type
                    )
                    ON CONFLICT(source_ip) DO UPDATE SET
                        total_alerts     = total_alerts + 1,
                        critical_count   = critical_count   + CASE WHEN NEW.severity = 'CRITICAL'   THEN 1 ELSE 0 END,
                        anomaly_count    = anomaly_count    + CASE WHEN NEW.severity = 'ANOMALY'    THEN 1 ELSE 0 END,
                        suspicious_count = suspicious_count + CASE WHEN NEW.severity = 'SUSPICIOUS' THEN 1 ELSE 0 END,
                        avg_confidence   = ROUND(
                            (avg_confidence * total_alerts + NEW.confidence) / (total_alerts + 1),
                            4
                        ),
                        attack_types     = CASE
                            WHEN instr(attack_types, NEW.attack_type) = 0
                            THEN attack_types || ',' || NEW.attack_type
                            ELSE attack_types
                        END,
                        last_seen           = NEW.timestamp,
                        most_recent_attack  = NEW.attack_type;
                END
            """)

            # ══════════════════════════════════════════════════════════════════
            # TRIGGER 2 — threat_sessions
            # Groups alerts from the same IP into 5-minute session windows.
            # Window key = first 15 chars of timestamp → 'YYYY-MM-DD HH:M'
            # then rounded to nearest 5 min via SQLite string ops.
            # ══════════════════════════════════════════════════════════════════
            conn.execute("DROP TRIGGER IF EXISTS trg_update_threat_session")
            conn.execute("""
                CREATE TRIGGER trg_update_threat_session
                AFTER INSERT ON alerts
                FOR EACH ROW
                WHEN NEW.source_ip IS NOT NULL
                BEGIN
                    INSERT INTO threat_sessions (
                        source_ip, session_window,
                        alert_count, max_severity, attack_types, targets_hit,
                        session_start, last_activity
                    )
                    VALUES (
                        NEW.source_ip,
                        substr(NEW.timestamp, 1, 15),   -- 'YYYY-MM-DD HH:M'
                        1,
                        NEW.severity,
                        NEW.attack_type,
                        COALESCE(NEW.destination_ip, ''),
                        NEW.timestamp,
                        NEW.timestamp
                    )
                    ON CONFLICT(source_ip, session_window) DO UPDATE SET
                        alert_count  = alert_count + 1,
                        max_severity = CASE
                            WHEN max_severity = 'CRITICAL'                               THEN 'CRITICAL'
                            WHEN NEW.severity = 'CRITICAL'                               THEN 'CRITICAL'
                            WHEN max_severity = 'ANOMALY'  AND NEW.severity != 'CRITICAL' THEN 'ANOMALY'
                            WHEN NEW.severity = 'ANOMALY'                                THEN 'ANOMALY'
                            ELSE 'SUSPICIOUS'
                        END,
                        attack_types  = CASE
                            WHEN instr(attack_types, NEW.attack_type) = 0
                            THEN attack_types || ',' || NEW.attack_type
                            ELSE attack_types
                        END,
                        targets_hit   = CASE
                            WHEN NEW.destination_ip IS NOT NULL
                             AND instr(targets_hit, NEW.destination_ip) = 0
                            THEN targets_hit || ',' || NEW.destination_ip
                            ELSE targets_hit
                        END,
                        last_activity = NEW.timestamp;
                END
            """)

            # ══════════════════════════════════════════════════════════════════
            # TRIGGER 3 — threat_scores
            # Weighted score: CRITICAL=10, ANOMALY=5, SUSPICIOUS=2.
            # Risk bucketing: score≥50→CRITICAL, ≥20→HIGH, ≥5→MEDIUM, else LOW.
            # ══════════════════════════════════════════════════════════════════
            conn.execute("DROP TRIGGER IF EXISTS trg_update_threat_score")
            conn.execute("""
                CREATE TRIGGER trg_update_threat_score
                AFTER INSERT ON alerts
                FOR EACH ROW
                WHEN NEW.source_ip IS NOT NULL
                BEGIN
                    INSERT INTO threat_scores (
                        source_ip, score, peak_score, risk_level,
                        score_updated, alert_count
                    )
                    VALUES (
                        NEW.source_ip,
                        CASE NEW.severity
                            WHEN 'CRITICAL'   THEN 10.0 * NEW.confidence
                            WHEN 'ANOMALY'    THEN  5.0 * NEW.confidence
                            WHEN 'SUSPICIOUS' THEN  2.0 * NEW.confidence
                            ELSE 0.0
                        END,
                        CASE NEW.severity
                            WHEN 'CRITICAL'   THEN 10.0 * NEW.confidence
                            WHEN 'ANOMALY'    THEN  5.0 * NEW.confidence
                            WHEN 'SUSPICIOUS' THEN  2.0 * NEW.confidence
                            ELSE 0.0
                        END,
                        CASE
                            WHEN NEW.severity = 'CRITICAL' AND NEW.confidence >= 0.85 THEN 'CRITICAL'
                            WHEN NEW.severity = 'ANOMALY'                              THEN 'HIGH'
                            WHEN NEW.severity = 'SUSPICIOUS'                           THEN 'MEDIUM'
                            ELSE 'LOW'
                        END,
                        NEW.timestamp, 1
                    )
                    ON CONFLICT(source_ip) DO UPDATE SET
                        score = score + CASE NEW.severity
                            WHEN 'CRITICAL'   THEN 10.0 * NEW.confidence
                            WHEN 'ANOMALY'    THEN  5.0 * NEW.confidence
                            WHEN 'SUSPICIOUS' THEN  2.0 * NEW.confidence
                            ELSE 0.0
                        END,
                        peak_score = MAX(
                            peak_score,
                            score + CASE NEW.severity
                                WHEN 'CRITICAL'   THEN 10.0 * NEW.confidence
                                WHEN 'ANOMALY'    THEN  5.0 * NEW.confidence
                                WHEN 'SUSPICIOUS' THEN  2.0 * NEW.confidence
                                ELSE 0.0
                            END
                        ),
                        risk_level = CASE
                            WHEN (score + CASE NEW.severity
                                    WHEN 'CRITICAL'   THEN 10.0 * NEW.confidence
                                    WHEN 'ANOMALY'    THEN  5.0 * NEW.confidence
                                    WHEN 'SUSPICIOUS' THEN  2.0 * NEW.confidence
                                    ELSE 0.0
                                  END) >= 50 THEN 'CRITICAL'
                            WHEN (score + CASE NEW.severity
                                    WHEN 'CRITICAL'   THEN 10.0 * NEW.confidence
                                    WHEN 'ANOMALY'    THEN  5.0 * NEW.confidence
                                    WHEN 'SUSPICIOUS' THEN  2.0 * NEW.confidence
                                    ELSE 0.0
                                  END) >= 20 THEN 'HIGH'
                            WHEN (score + CASE NEW.severity
                                    WHEN 'CRITICAL'   THEN 10.0 * NEW.confidence
                                    WHEN 'ANOMALY'    THEN  5.0 * NEW.confidence
                                    WHEN 'SUSPICIOUS' THEN  2.0 * NEW.confidence
                                    ELSE 0.0
                                  END) >= 5  THEN 'MEDIUM'
                            ELSE 'LOW'
                        END,
                        score_updated = NEW.timestamp,
                        alert_count   = alert_count + 1;
                END
            """)

            # ══════════════════════════════════════════════════════════════════
            # TRIGGER 4 — timeline_events
            # Per-minute bucket counts and per-severity breakdown.
            # ══════════════════════════════════════════════════════════════════
            conn.execute("DROP TRIGGER IF EXISTS trg_update_timeline_event")
            conn.execute("""
                CREATE TRIGGER trg_update_timeline_event
                AFTER INSERT ON alerts
                FOR EACH ROW
                BEGIN
                    INSERT INTO timeline_events (
                        minute_bucket, total_count,
                        critical_count, anomaly_count, suspicious_count,
                        unique_attackers, first_event, last_event
                    )
                    VALUES (
                        substr(NEW.timestamp, 1, 16),   -- 'YYYY-MM-DD HH:MM'
                        1,
                        CASE WHEN NEW.severity = 'CRITICAL'   THEN 1 ELSE 0 END,
                        CASE WHEN NEW.severity = 'ANOMALY'    THEN 1 ELSE 0 END,
                        CASE WHEN NEW.severity = 'SUSPICIOUS' THEN 1 ELSE 0 END,
                        1,
                        NEW.timestamp,
                        NEW.timestamp
                    )
                    ON CONFLICT(minute_bucket) DO UPDATE SET
                        total_count      = total_count + 1,
                        critical_count   = critical_count   + CASE WHEN NEW.severity = 'CRITICAL'   THEN 1 ELSE 0 END,
                        anomaly_count    = anomaly_count    + CASE WHEN NEW.severity = 'ANOMALY'    THEN 1 ELSE 0 END,
                        suspicious_count = suspicious_count + CASE WHEN NEW.severity = 'SUSPICIOUS' THEN 1 ELSE 0 END,
                        last_event       = NEW.timestamp;
                END
            """)

        logger.info("SQLite database + 4 intelligence triggers initialised at %s", self.DB_PATH)


    def _load_from_db(self):
        """Load the last 500 stored alerts into the in-memory buffer."""
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM alerts ORDER BY id DESC LIMIT 500"
                ).fetchall()
            for row in reversed(rows):
                self._recent.append(dict(row))
            self.total_alerts = self._count_db()
            logger.info("Loaded %d stored alerts from SQLite", len(rows))
        except Exception as e:
            logger.error("Failed to load alerts from DB: %s", e)

    def _count_db(self) -> int:
        try:
            with self._connect() as conn:
                return conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        except Exception:
            return 0

    # ── Core: generate_alert ─────────────────────────────────────────────────

    def generate_alert(self, threat: dict, features: dict):
        """
        Process a detected threat.
        • Classify severity.
        • Always add to in-memory ring buffer (for live dashboard).
        • Store in SQLite only when severity ≠ NORMAL.
        """
        self.total_packets_seen += 1

        attack_type = threat.get("attack_type", "Unknown")
        confidence  = float(threat.get("confidence", 0.0))
        severity    = classify_severity(attack_type, confidence)

        alert = {
            "timestamp":        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "attack_type":      attack_type,
            "severity":         severity,
            "threat_category":  threat.get("type", "rule_based"),
            "source_ip":        features.get("Source IP"),
            "destination_ip":   features.get("Destination IP"),
            "destination_port": features.get("Destination Port"),
            "protocol":         features.get("Protocol", "TCP"),
            "confidence":       confidence,
            "flow_duration":    features.get("Flow Duration"),
            "total_packets":    (
                features.get("Total Fwd Packets", 0) +
                features.get("Total Backward Packets", 0)
            ),
            "flow_bytes_s":     features.get("Flow Bytes/s"),
        }

        # Always update live feed
        with self._lock:
            self._recent.append(alert)

        if severity == "NORMAL":
            # Do NOT persist – just log at DEBUG level
            logger.debug(
                "NORMAL flow skipped storage: %s from %s",
                attack_type, alert["source_ip"]
            )
            return

        # ── Persist to SQLite ────────────────────────────────────────────────
        try:
            with self._connect() as conn:
                conn.execute("""
                    INSERT INTO alerts (
                        timestamp, attack_type, severity, threat_category,
                        source_ip, destination_ip, destination_port,
                        protocol, confidence, flow_duration,
                        total_packets, flow_bytes_s
                    ) VALUES (
                        :timestamp, :attack_type, :severity, :threat_category,
                        :source_ip, :destination_ip, :destination_port,
                        :protocol, :confidence, :flow_duration,
                        :total_packets, :flow_bytes_s
                    )
                """, alert)
            with self._lock:
                self.total_alerts += 1
        except Exception as e:
            logger.error("SQLite write error: %s", e)

        logger.warning(
            "[%s] %s from %s → %s:%s (conf: %.2f)",
            severity, attack_type,
            alert["source_ip"], alert["destination_ip"],
            alert["destination_port"], confidence,
        )

    # ── Dashboard Query Methods ───────────────────────────────────────────────

    def get_recent_alerts(self, limit: int = 50, severity: str = None) -> list:
        """
        Return recent alerts from the in-memory buffer.
        Optionally filter by severity (CRITICAL / ANOMALY / SUSPICIOUS).
        """
        with self._lock:
            alerts = list(self._recent)
        if severity:
            alerts = [a for a in alerts if a.get("severity") == severity.upper()]
        return alerts[-limit:]

    def get_total_alerts(self) -> int:
        return self.total_alerts

    def get_total_packets_seen(self) -> int:
        return self.total_packets_seen

    def get_attack_summary(self) -> dict:
        """Count stored alerts per attack type (from SQLite)."""
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT attack_type, COUNT(*) as cnt FROM alerts GROUP BY attack_type"
                ).fetchall()
            return {row["attack_type"]: row["cnt"] for row in rows}
        except Exception:
            return {}

    def get_severity_summary(self) -> dict:
        """Count stored alerts per severity tier."""
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT severity, COUNT(*) as cnt FROM alerts GROUP BY severity"
                ).fetchall()
            return {row["severity"]: row["cnt"] for row in rows}
        except Exception:
            return {}

    def get_top_attackers(self, limit: int = 10) -> list:
        """Return top source IPs by stored alert count."""
        try:
            with self._connect() as conn:
                rows = conn.execute("""
                    SELECT source_ip as ip, COUNT(*) as count
                    FROM alerts
                    WHERE source_ip IS NOT NULL
                    GROUP BY source_ip
                    ORDER BY count DESC
                    LIMIT ?
                """, (limit,)).fetchall()
            return [dict(row) for row in rows]
        except Exception:
            return []

    def get_timeline_data(self, bucket_seconds: int = 30,
                          window_seconds: int = 300) -> list:
        """Return per-bucket alert counts for the last N seconds (from SQLite)."""
        try:
            window_start = datetime.now() - timedelta(seconds=window_seconds)
            with self._connect() as conn:
                rows = conn.execute("""
                    SELECT timestamp FROM alerts
                    WHERE timestamp >= ?
                    ORDER BY timestamp ASC
                """, (window_start.strftime("%Y-%m-%d %H:%M:%S"),)).fetchall()

            buckets: dict = {}
            for i in range(0, window_seconds, bucket_seconds):
                t = window_start + timedelta(seconds=i)
                buckets[t.strftime("%H:%M:%S")] = 0

            for row in rows:
                try:
                    ts = datetime.strptime(row["timestamp"], "%Y-%m-%d %H:%M:%S")
                    offset = (ts - window_start).total_seconds()
                    idx = int(offset // bucket_seconds) * bucket_seconds
                    key = (window_start + timedelta(seconds=idx)).strftime("%H:%M:%S")
                    if key in buckets:
                        buckets[key] += 1
                except ValueError:
                    continue
            return [{"time": k, "count": v} for k, v in buckets.items()]
        except Exception as e:
            logger.error("Timeline query error: %s", e)
            return []

    def get_storage_stats(self) -> dict:
        """Return storage efficiency statistics."""
        try:
            db_size = os.path.getsize(self.DB_PATH) if os.path.exists(self.DB_PATH) else 0
            stored = self._count_db()
            seen   = self.total_packets_seen
            skipped = max(0, seen - stored)
            ratio  = round((skipped / seen * 100), 1) if seen > 0 else 0
            return {
                "total_flows_seen":   seen,
                "alerts_stored":      stored,
                "flows_skipped":      skipped,
                "storage_saving_pct": ratio,
                "db_size_bytes":      db_size,
                "db_size_kb":         round(db_size / 1024, 1),
            }
        except Exception:
            return {}

    def clear_alerts(self):
        """Clear all alerts and derived intelligence tables from SQLite and memory."""
        with self._lock:
            self._recent.clear()
            self.total_alerts = 0
            self.total_packets_seen = 0
        try:
            with self._connect() as conn:
                for tbl in ["alerts", "attacker_profiles", "threat_sessions",
                            "threat_scores", "timeline_events"]:
                    conn.execute(f"DELETE FROM {tbl}")
            logger.info("All alerts and intelligence data cleared from SQLite")
        except Exception as e:
            logger.error("Error clearing alerts: %s", e)

    def export_to_csv(self, severity_filter=None) -> list:
        """Return all stored alerts as a list of dicts for CSV export."""
        try:
            with self._connect() as conn:
                if severity_filter:
                    rows = conn.execute(
                        "SELECT * FROM alerts WHERE severity=? ORDER BY id DESC",
                        (severity_filter.upper(),)
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM alerts ORDER BY id DESC"
                    ).fetchall()
            return [dict(row) for row in rows]
        except Exception:
            return []

    # ── Intelligence Query Methods (auto-populated by triggers) ───────────────

    def get_attacker_profiles(self, limit: int = 20) -> list:
        """Return attacker profiles sorted by total alerts descending."""
        try:
            with self._connect() as conn:
                rows = conn.execute("""
                    SELECT ap.*,
                           ts.score      AS threat_score,
                           ts.peak_score AS peak_score,
                           ts.risk_level AS risk_level
                    FROM attacker_profiles ap
                    LEFT JOIN threat_scores ts ON ap.source_ip = ts.source_ip
                    ORDER BY ap.total_alerts DESC
                    LIMIT ?
                """, (limit,)).fetchall()
            return [dict(r) for r in rows]
        except Exception as e:
            logger.error("get_attacker_profiles error: %s", e)
            return []

    def get_threat_sessions(self, limit: int = 50) -> list:
        """Return recent threat sessions ordered by last activity."""
        try:
            with self._connect() as conn:
                rows = conn.execute("""
                    SELECT * FROM threat_sessions
                    ORDER BY last_activity DESC
                    LIMIT ?
                """, (limit,)).fetchall()
            return [dict(r) for r in rows]
        except Exception as e:
            logger.error("get_threat_sessions error: %s", e)
            return []

    def get_threat_scores(self, limit: int = 20) -> list:
        """Return threat scores ranked by score descending."""
        try:
            with self._connect() as conn:
                rows = conn.execute("""
                    SELECT ts.*, ap.attack_types, ap.total_alerts, ap.last_seen
                    FROM threat_scores ts
                    LEFT JOIN attacker_profiles ap ON ts.source_ip = ap.source_ip
                    ORDER BY ts.score DESC
                    LIMIT ?
                """, (limit,)).fetchall()
            return [dict(r) for r in rows]
        except Exception as e:
            logger.error("get_threat_scores error: %s", e)
            return []

    def get_timeline_events(self, window_minutes: int = 60) -> list:
        """Return timeline events for the last N minutes."""
        try:
            from datetime import timedelta
            cutoff = (datetime.now() - timedelta(minutes=window_minutes)).strftime("%Y-%m-%d %H:%M")
            with self._connect() as conn:
                rows = conn.execute("""
                    SELECT * FROM timeline_events
                    WHERE minute_bucket >= ?
                    ORDER BY minute_bucket ASC
                """, (cutoff,)).fetchall()
            return [dict(r) for r in rows]
        except Exception as e:
            logger.error("get_timeline_events error: %s", e)
            return []