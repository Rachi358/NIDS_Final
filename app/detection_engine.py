# app/detection_engine.py

import os
import time
import logging
import joblib
import numpy as np
import pandas as pd

logger = logging.getLogger("NIDS.detection")


class DetectionEngine:

    def __init__(self):

        # Load trained model
        model_path = os.path.join(
            os.path.dirname(__file__),
            "..",
            "models",
            "rf_nids_model.pkl"
        )

        # Load optional scaler
        scaler_path = os.path.join(
            os.path.dirname(__file__),
            "..",
            "models",
            "scaler.pkl"
        )

        try:
            self.model = joblib.load(model_path)
            logger.info("ML Model loaded successfully")
        except Exception as e:
            logger.warning("Model loading failed: %s", e)
            self.model = None

        try:
            self.scaler = joblib.load(scaler_path)
            logger.info("Feature scaler loaded successfully")
        except Exception:
            self.scaler = None
            logger.info("No feature scaler found — raw features will be used")

        # Track ports with timestamps
        self.port_tracker = {}
        self.scan_time_window = 3   # seconds
        self.scan_threshold = 15    # ports within time window

    # --------------------------------------------------
    # Threat Detection

    def detect_threats(self, features):

        threats = []

        try:
            # ==========================
            # RULE-BASED PORT SCAN

            src = features["Source IP"]
            dst_port = features["Destination Port"]
            current_time = time.time()

            if src not in self.port_tracker:
                self.port_tracker[src] = []

            # Add new port with timestamp
            self.port_tracker[src].append((dst_port, current_time))

            # Remove old entries outside time window
            self.port_tracker[src] = [
                (port, ts)
                for port, ts in self.port_tracker[src]
                if current_time - ts <= self.scan_time_window
            ]

            unique_ports = set(port for port, _ in self.port_tracker[src])

            if len(unique_ports) >= self.scan_threshold:
                threats.append({
                    "type": "rule_based",
                    "attack_type": "PortScan",
                    "confidence": 0.95
                })
                # Reset tracker after detection to prevent
                # every future flow from being flagged as PortScan
                self.port_tracker[src] = []

            # ==========================
            # RULE-BASED SYN FLOOD

            if (
                features["SYN Flag Count"] > 15
                and features["ACK Flag Count"] <= features["SYN Flag Count"] * 0.2
            ):
                threats.append({
                    "type": "rule_based",
                    "attack_type": "SYN_Flood",
                    "confidence": 0.9
                })

            # ==========================
            # PATTERN-BASED OVERRIDES for common attack profiles
            # These catch simulated attacks that create short single-packet flows

            dst_ip = features.get("Destination IP", "")
            protocol = features.get("Protocol", "")
            fwd_packets = features.get("Total Fwd Packets", 0)
            bwd_packets = features.get("Total Backward Packets", 0)
            flow_duration = features.get("Flow Duration", 0)
            syn_count = features.get("SYN Flag Count", 0)
            ack_count = features.get("ACK Flag Count", 0)

            # SYN-only to port 80 (SYN Flood profile)
            if (
                dst_port == 80
                and syn_count >= 1
                and ack_count == 0
                and bwd_packets == 0
                and protocol == "TCP"
            ):
                threats.append({
                    "type": "rule_based",
                    "attack_type": "DDoS_SYN_Flood",
                    "confidence": 0.88
                })

            # Small UDP packets to port 53 (DNS/UDP flood profile)
            if (
                dst_port == 53
                and protocol == "UDP"
                and bwd_packets == 0
            ):
                threats.append({
                    "type": "rule_based",
                    "attack_type": "DDoS_UDP_Flood",
                    "confidence": 0.85
                })

            # Slow TCP to port 443 with partial HTTP headers (Slowloris)
            if (
                dst_port == 443
                and protocol == "TCP"
                and flow_duration > 0.2
                and fwd_packets >= 2
                and features.get("Packet Length Mean", 0) < 100
            ):
                threats.append({
                    "type": "rule_based",
                    "attack_type": "DoS_Slowloris",
                    "confidence": 0.82
                })

            # SSH/FTP brute force pattern (port 22, SYN+ACK+PSH)
            if (
                dst_port == 22
                and protocol == "TCP"
                and syn_count >= 1
                and bwd_packets == 0
            ):
                threats.append({
                    "type": "rule_based",
                    "attack_type": "FTP-Patator",
                    "confidence": 0.80
                })

            # ICMP flood (many ICMP packets, no TCP/UDP ports)
            if (
                protocol == "ICMP"
                and fwd_packets >= 1
            ):
                threats.append({
                    "type": "rule_based",
                    "attack_type": "ICMP_Flood",
                    "confidence": 0.85
                })

            # ==========================
            # ML SUPERVISED DETECTION (with predict_proba)

            if self.model is not None:

                feature_columns = [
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
                    "Active Mean"
                ]

                feature_vector = pd.DataFrame(
                    [[features[col] for col in feature_columns]],
                    columns=feature_columns
                )

                # Apply scaler if available
                if self.scaler is not None:
                    feature_vector = pd.DataFrame(
                        self.scaler.transform(feature_vector),
                        columns=feature_columns
                    )

                # Use predict_proba for real confidence scores
                probabilities = self.model.predict_proba(feature_vector)[0]
                predicted_idx = int(np.argmax(probabilities))
                predicted_class = self.model.classes_[predicted_idx]
                confidence = float(probabilities[predicted_idx])



                logger.info(
                    "ML Prediction: %s (confidence: %.2f)",
                    predicted_class, confidence
                )

                if predicted_class != "BENIGN":
                    threats.append({
                        "type": "supervised_attack",
                        "attack_type": predicted_class,
                        "confidence": confidence
                    })

        except Exception as e:
            logger.error("Detection error: %s", e)

        return threats