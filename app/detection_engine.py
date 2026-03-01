# app/detection_engine.py

import os
import time
import joblib
import pandas as pd


class DetectionEngine:

    def __init__(self):

        # Load trained model
        model_path = os.path.join(
            os.path.dirname(__file__),
            "..",
            "models",
            "rf_nids_model.pkl"
        )

        try:
            self.model = joblib.load(model_path)
            print(" ML Model Loaded Successfully")
        except Exception as e:
            print(" Model Loading Failed:", e)
            self.model = None

        # Track ports with timestamps
        self.port_tracker = {}
        self.scan_time_window = 5   # seconds
        self.scan_threshold = 10    # ports within time window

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

            # ==========================
            # RULE-BASED SYN FLOOD
           

            if (
                features["SYN Flag Count"] > 20
                and features["ACK Flag Count"] == 0
            ):
                threats.append({
                    "type": "rule_based",
                    "attack_type": "SYN_Flood",
                    "confidence": 0.9
                })

            # ==========================
            # ML SUPERVISED DETECTION
         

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

                prediction = self.model.predict(feature_vector)[0]
                print("Model Prediction:", prediction)

                if prediction != "BENIGN":
                    threats.append({
                        "type": "supervised_attack",
                        "attack_type": prediction,
                        "confidence": 1.0
                    })

        except Exception as e:
            print(" Detection error:", e)

        return threats