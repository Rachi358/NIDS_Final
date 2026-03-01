# app/alert_system.py

import os
import json
from datetime import datetime


class AlertSystem:

    def __init__(self, log_file="logs/ids_alerts.json"):

        # Ensure logs directory exists
        os.makedirs(os.path.dirname(log_file), exist_ok=True)

        self.log_file = log_file
        self.alerts = []
        self.total_alerts = 0

        # Load existing alerts if file exists
        if os.path.exists(self.log_file):
            try:
                with open(self.log_file, "r") as f:
                    self.alerts = json.load(f)
                    self.total_alerts = len(self.alerts)
            except (json.JSONDecodeError, FileNotFoundError):
                self.alerts = []
                self.total_alerts = 0

    # --------------------------------------------------
    # Generate Alert
    
    def generate_alert(self, threat, features):

        alert = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "attack_type": threat.get("attack_type"),
            "threat_category": threat.get("type"),
            "source_ip": features.get("Source IP"),
            "destination_ip": features.get("Destination IP"),
            "destination_port": features.get("Destination Port"),
            "confidence": threat.get("confidence", 0.0)
        }

        # Store in memory
        self.alerts.append(alert)
        self.total_alerts += 1

        # Persist to JSON file
        try:
            with open(self.log_file, "w") as f:
                json.dump(self.alerts, f, indent=4)
        except Exception as e:
            print(" Error writing alert log:", e)

        print(" Alert Stored:", alert)

    # --------------------------------------------------
    # Dashboard Access Methods
    
    def get_recent_alerts(self, limit=10):
        return self.alerts[-limit:]

    def get_total_alerts(self):
        return self.total_alerts