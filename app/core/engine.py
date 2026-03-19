"""
app/core/engine.py
-------------------
Rule-based and ML-based threat detection engine for the NIDS system.

:class:`DetectionEngine` analyses per-flow feature dictionaries produced by
:class:`~app.core.flows.FlowManager` and returns a (possibly empty) list of
threat records.  Detection runs two complementary strategies:

1. **Rule-based**: deterministic pattern matching for known attack signatures
   (PortScan, SYN Flood, DDoS variants, Brute-Force, ICMP Flood).
2. **Supervised ML**: a trained scikit-learn classifier (default: Random Forest)
   that provides class-level probability scores for multi-class detection.

Model and scaler paths are read from :mod:`config.settings` so they can be
overridden at runtime through environment variables.
"""

import logging
import time
from typing import Any

import joblib          # type: ignore[import]
import numpy as np     # type: ignore[import]
import pandas as pd    # type: ignore[import]

from config import settings

logger = logging.getLogger("NIDS.detection")

# ------------------------------------------------------------------
# Type aliases
# ------------------------------------------------------------------
Features = dict[str, Any]
Threat   = dict[str, Any]

# Feature columns the ML model expects (must match training order)
ML_FEATURE_COLUMNS: list[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "SYN Flag Count",
    "ACK Flag Count",
    "FIN Flag Count",
    "Packet Length Mean",
    "Packet Length Std",
    "Idle Mean",
    "Active Mean",
]


class DetectionEngine:
    """
    Hybrid IDS detection engine combining rule-based and ML-based strategies.

    Loaded once at startup; thread-safe for concurrent reads as long as no
    mutable state is modified after initialisation.

    Attributes:
        model:  Loaded scikit-learn classifier, or ``None`` if unavailable.
        scaler: Fitted ``StandardScaler``, or ``None`` if unavailable.
        port_tracker: Per-source-IP port-access history for PortScan detection.
    """

    def __init__(self) -> None:
        self.model  = self._load_artifact(settings.MODEL_PATH,  "ML model")
        self.scaler = self._load_artifact(settings.SCALER_PATH, "feature scaler", optional=True)

        # PortScan state
        self.port_tracker: dict[str, list[tuple[int, float]]] = {}
        self.scan_threshold: int = settings.PORTSCAN_THRESHOLD
        self.scan_time_window: int = settings.PORTSCAN_WINDOW

    # ------------------------------------------------------------------
    # Startup helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _load_artifact(path: str, name: str, optional: bool = False):
        """
        Attempt to load a joblib-serialised artefact from *path*.

        Args:
            path:     Filesystem path to the ``.pkl`` file.
            name:     Human-readable label used in log messages.
            optional: When ``True``, a missing file is logged at INFO
                      rather than WARNING. Defaults to ``False``.

        Returns:
            The deserialised object, or ``None`` on failure.
        """
        try:
            obj = joblib.load(path)
            logger.info("%s loaded from %s", name.capitalize(), path)
            return obj
        except Exception as exc:
            level = logger.info if optional else logger.warning
            level("Could not load %s (%s): %s", name, path, exc)  # type: ignore[operator]
            return None

    # ------------------------------------------------------------------
    # Rule-based detection helpers
    # ------------------------------------------------------------------

    def _check_port_scan(self, src_ip: str, dst_port: int) -> list[Threat]:
        """
        Detect horizontal port scans from a single source IP.

        Maintains a sliding time-window of recently touched ports per source.
        Fires when the number of unique ports exceeds :attr:`scan_threshold`
        within :attr:`scan_time_window` seconds.

        Args:
            src_ip:   Source IP address.
            dst_port: Destination port from the current flow.

        Returns:
            A single-element list containing the PortScan threat, or ``[]``.
        """
        now = time.time()
        history = self.port_tracker.setdefault(src_ip, [])
        history.append((dst_port, now))
        # Prune entries outside the time window
        self.port_tracker[src_ip] = [
            (p, ts) for (p, ts) in history if now - ts <= self.scan_time_window
        ]
        unique = {p for p, _ in self.port_tracker[src_ip]}
        if len(unique) >= self.scan_threshold:
            self.port_tracker[src_ip] = []    # reset to avoid repeated firing
            return [{"type": "rule_based", "attack_type": "PortScan", "confidence": 0.95}]
        return []

    @staticmethod
    def _apply_rule_patterns(features: Features) -> list[Threat]:
        """
        Apply signature-based pattern rules to *features*.

        Detects: SYN Flood, DDoS SYN, DDoS UDP, Slowloris, FTP-Patator,
        and ICMP Flood.

        Args:
            features: Flow feature dictionary.

        Returns:
            List of threat dicts (may be empty).
        """
        threats: list[Threat] = []
        proto   = features.get("Protocol", "")
        port    = features.get("Destination Port", 0)
        syn     = features.get("SYN Flag Count", 0)
        ack     = features.get("ACK Flag Count", 0)
        fwd     = features.get("Total Fwd Packets", 0)
        bwd     = features.get("Total Backward Packets", 0)
        dur     = features.get("Flow Duration", 0)
        pkt_avg = features.get("Packet Length Mean", 0)

        # SYN Flood (rule: >15 SYN with almost no ACK)
        if syn > 15 and ack <= syn * 0.2:
            threats.append({"type": "rule_based", "attack_type": "SYN_Flood", "confidence": 0.90})

        # DDoS SYN Flood (SYN-only to port 80)
        if port == 80 and syn >= 1 and ack == 0 and bwd == 0 and proto == "TCP":
            threats.append({"type": "rule_based", "attack_type": "DDoS_SYN_Flood", "confidence": 0.88})

        # DDoS UDP Flood (small UDP bursts to port 53)
        if port == 53 and proto == "UDP" and bwd == 0:
            threats.append({"type": "rule_based", "attack_type": "DDoS_UDP_Flood", "confidence": 0.85})

        # Slowloris (slow TCP to port 443 with small payloads)
        if port == 443 and proto == "TCP" and dur > 0.2 and fwd >= 2 and pkt_avg < 100:
            threats.append({"type": "rule_based", "attack_type": "DoS_Slowloris", "confidence": 0.82})

        # FTP/SSH Brute-Force (SYN-only attempts to port 22)
        if port == 22 and proto == "TCP" and syn >= 1 and bwd == 0:
            threats.append({"type": "rule_based", "attack_type": "FTP-Patator", "confidence": 0.80})

        # ICMP Flood
        if proto == "ICMP" and fwd >= 1:
            threats.append({"type": "rule_based", "attack_type": "ICMP_Flood", "confidence": 0.85})

        return threats

    # ------------------------------------------------------------------
    # ML detection
    # ------------------------------------------------------------------

    def _ml_detect(self, features: Features) -> list[Threat]:
        """
        Run the trained ML classifier on *features*.

        Applies the optional feature scaler then calls ``predict_proba``.
        Returns an empty list when the top prediction is BENIGN or when
        no model is loaded.

        Args:
            features: Flow feature dictionary.

        Returns:
            List containing at most one ML-based threat dict.
        """
        if self.model is None:
            return []

        try:
            df = pd.DataFrame(
                [[features[col] for col in ML_FEATURE_COLUMNS]],
                columns=ML_FEATURE_COLUMNS,
            )
            if self.scaler is not None:
                df = pd.DataFrame(self.scaler.transform(df), columns=ML_FEATURE_COLUMNS)

            proba       = self.model.predict_proba(df)[0]
            idx         = int(np.argmax(proba))
            label       = self.model.classes_[idx]
            confidence  = float(proba[idx])

            logger.info("ML prediction: %s (confidence: %.2f)", label, confidence)

            if label != "BENIGN":
                return [{"type": "supervised_attack", "attack_type": label, "confidence": confidence}]
        except Exception as exc:
            logger.error("ML detection error: %s", exc)

        return []

    # ------------------------------------------------------------------
    # Public entry-point
    # ------------------------------------------------------------------

    def detect_threats(self, features: Features) -> list[Threat]:
        """
        Analyse a finalised flow and return all detected threats.

        Runs rule-based checks first, then the ML model.  Both strategies
        may fire on the same flow (e.g. a PortScan AND the ML model detects
        an anomaly class).

        Args:
            features: Flow feature dictionary produced by
                      :class:`~app.core.flows.FlowManager`.

        Returns:
            A list of threat dicts.  Each dict contains at least
            ``"type"``, ``"attack_type"``, and ``"confidence"``.
            Returns an empty list for benign flows.
        """
        threats: list[Threat] = []

        try:
            src_ip   = features["Source IP"]
            dst_port = features["Destination Port"]

            threats.extend(self._check_port_scan(src_ip, dst_port))
            threats.extend(self._apply_rule_patterns(features))
            threats.extend(self._ml_detect(features))
        except Exception as exc:
            logger.error("Detection error: %s", exc)

        return threats
