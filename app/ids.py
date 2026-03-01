# app/ids.py

import queue
import signal
import sys
from .packet_capture import PacketCapture
from .detection_engine import DetectionEngine
from .alert_system import AlertSystem
from .flow_manager import FlowManager


class IntrusionDetectionSystem:

    def __init__(self, interface="eth0", flow_timeout=2):

        self.interface = interface
        self.packet_capture = PacketCapture()
        self.flow_manager = FlowManager(flow_timeout=flow_timeout)
        self.detection_engine = DetectionEngine()
        self.alert_system = AlertSystem()

        self.running = False

    # -----------------------------
    # Graceful Shutdown

    def _handle_shutdown(self, signum, frame):
        print("\n Stopping IDS...")
        self.running = False
        self.packet_capture.stop()
        sys.exit(0)

    # -----------------------------
    # Start IDS
    def start(self):

        print(f" Starting IDS on interface: {self.interface}")

        signal.signal(signal.SIGINT, self._handle_shutdown)

        self.packet_capture.start_capture(self.interface)
        self.running = True

        while self.running:
            try:
                # 1️ Get packet if available
                try:
                    packet = self.packet_capture.packet_queue.get(timeout=1)
                    self.flow_manager.update_flow(packet)
                except queue.Empty:
                    pass

                # 2️ Check expired flows (VERY IMPORTANT)
                expired_flows = self.flow_manager.check_expired_flows()

                for features in expired_flows:
                    print(" Flow ready for detection")

                    threats = self.detection_engine.detect_threats(features)

                    if threats:
                        for threat in threats:
                            print(" Attack Detected:", threat)
                            self.alert_system.generate_alert(threat, features)
                    else:
                        print(" No Threat Detected")

            except Exception as e:
                print(" IDS Runtime Error:", e)