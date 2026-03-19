# app/ids.py

import queue
import signal
import sys
import logging
import threading
from .packet_capture import PacketCapture
from .detection_engine import DetectionEngine
from .alert_system import AlertSystem
from .flow_manager import FlowManager
from .dashboard import create_dashboard_app

logger = logging.getLogger("NIDS.core")


class IntrusionDetectionSystem:

    def __init__(self, interface="eth0", flow_timeout=2, dashboard_port=5000):

        self.interface = interface
        self.dashboard_port = dashboard_port
        self.packet_capture = PacketCapture()
        self.flow_manager = FlowManager(flow_timeout=flow_timeout)
        self.detection_engine = DetectionEngine()
        self.alert_system = AlertSystem()

        self.running = False

    # -----------------------------
    # Graceful Shutdown

    def _handle_shutdown(self, signum, frame):
        logger.info("Stopping IDS...")
        self.running = False
        self.packet_capture.stop()
        sys.exit(0)

    # -----------------------------
    # Start Dashboard
    def _start_dashboard(self):
        """Start the Flask web dashboard in a background daemon thread."""
        app = create_dashboard_app(
            self.alert_system,
            flow_manager=self.flow_manager,
            detection_engine=self.detection_engine
        )

        dashboard_thread = threading.Thread(
            target=app.run,
            kwargs={"host": "0.0.0.0", "port": self.dashboard_port, "debug": False},
            daemon=True
        )
        dashboard_thread.start()
        logger.info("Dashboard started at http://localhost:%d", self.dashboard_port)

    # -----------------------------
    # Start IDS
    def start(self):

        logger.info("Starting IDS on interface: %s", self.interface)

        signal.signal(signal.SIGINT, self._handle_shutdown)

        # Start web dashboard
        self._start_dashboard()

        self.packet_capture.start_capture(self.interface)
        self.running = True

        while self.running:
            try:
                # 1. Get packet if available
                try:
                    packet = self.packet_capture.packet_queue.get(timeout=1)
                    self.flow_manager.update_flow(packet)
                except queue.Empty:
                    pass

                # 2. Check expired flows
                expired_flows = self.flow_manager.check_expired_flows()

                for features in expired_flows:
                    logger.info("Flow ready for detection")

                    threats = self.detection_engine.detect_threats(features)

                    if threats:
                        for threat in threats:
                            logger.warning("Attack Detected: %s", threat)
                            self.alert_system.generate_alert(threat, features)
                    else:
                        # Count benign flows for storage-saving metrics
                        self.alert_system.total_packets_seen += 1
                        logger.info("No threat detected")

            except Exception as e:
                logger.error("IDS Runtime Error: %s", e)