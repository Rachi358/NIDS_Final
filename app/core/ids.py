"""
app/core/ids.py
----------------
Top-level orchestrator for the NIDS detection pipeline.

:class:`IntrusionDetectionSystem` wires together the four subsystems:

- :class:`~app.core.capture.PacketCapture`  — raw packet ingestion
- :class:`~app.core.flows.FlowManager`      — flow aggregation
- :class:`~app.core.engine.DetectionEngine` — threat detection
- :class:`~app.db.alerts.AlertSystem`       — storage & notifications

The Flask dashboard is launched in a daemon thread so it does not block
the main packet-processing loop.
"""

import logging
import queue
import signal
import sys
import threading

from config import settings
from app.core.capture import PacketCapture
from app.core.flows   import FlowManager
from app.core.engine  import DetectionEngine
from app.db.alerts    import AlertSystem
from app.api.routes   import create_dashboard_app, monitoring_state

logger = logging.getLogger("NIDS.core")


class IntrusionDetectionSystem:
    """
    Orchestrates the full NIDS pipeline from packet capture to alerting.

    Args:
        interface:      Network interface to sniff on.
                        Defaults to the value in :mod:`config.settings`.
        flow_timeout:   Seconds of inactivity before a flow is finalised.
        dashboard_port: TCP port for the Flask web dashboard.
    """

    def __init__(
        self,
        interface:      str   = settings.INTERFACE,
        flow_timeout:   float = settings.FLOW_TIMEOUT,
        dashboard_port: int   = settings.DASHBOARD_PORT,
    ) -> None:
        self.interface      = interface
        self.dashboard_port = dashboard_port

        # Core components
        self.packet_capture   = PacketCapture()
        self.flow_manager     = FlowManager(flow_timeout=flow_timeout)
        self.detection_engine = DetectionEngine()
        self.alert_system     = AlertSystem()

        self.running = False

    # ------------------------------------------------------------------
    # Signal handling
    # ------------------------------------------------------------------

    def _handle_shutdown(self, signum, frame) -> None:
        """Handle SIGINT (Ctrl-C) for graceful shutdown."""
        logger.info("Shutdown signal received — stopping IDS…")
        self.running = False
        self.packet_capture.stop()
        sys.exit(0)

    # ------------------------------------------------------------------
    # Dashboard
    # ------------------------------------------------------------------

    def _start_dashboard(self) -> None:
        """Launch the Flask dashboard in a background daemon thread."""
        app = create_dashboard_app(
            self.alert_system,
            flow_manager=self.flow_manager,
            detection_engine=self.detection_engine,
        )

        thread = threading.Thread(
            target=app.run,
            kwargs={
                "host":  settings.DASHBOARD_HOST,
                "port":  self.dashboard_port,
                "debug": False,
            },
            daemon=True,
            name="Dashboard",
        )
        thread.start()
        logger.info(
            "Dashboard available at http://%s:%d",
            "localhost", self.dashboard_port,
        )

    # ------------------------------------------------------------------
    # Main loop
    # ------------------------------------------------------------------

    def start(self) -> None:
        """
        Start the IDS: register signal handler, launch dashboard,
        begin packet capture, and enter the processing loop.

        The loop:
        1. Dequeues one packet (with a 1 s timeout to stay responsive).
        2. Updates the flow table with the packet.
        3. Finalises any expired flows.
        4. Runs threat detection on each expired flow.
        5. Generates an alert for threats or counts the benign flow.
        """
        logger.info("Starting IDS on interface: %s", self.interface)
        signal.signal(signal.SIGINT, self._handle_shutdown)

        self._start_dashboard()
        self.packet_capture.start_capture(self.interface)
        self.running = True

        while self.running:
            try:
                # 1. Dequeue the next packet (always drain to prevent back-pressure)
                try:
                    packet = self.packet_capture.packet_queue.get(timeout=1)
                    if monitoring_state["status"] == "running":
                        self.flow_manager.update_flow(packet)
                except queue.Empty:
                    pass

                # 2. Skip detection when paused or stopped
                if monitoring_state["status"] != "running":
                    continue

                # 3. Process expired flows
                for features in self.flow_manager.check_expired_flows():
                    logger.debug("Flow ready for detection")
                    threats = self.detection_engine.detect_threats(features)

                    if threats:
                        for threat in threats:
                            logger.warning("Threat detected: %s", threat)
                            self.alert_system.generate_alert(threat, features)
                    else:
                        # Count benign flows for storage-efficiency metrics
                        self.alert_system.total_packets_seen += 1
                        logger.debug("Benign flow — no threat detected")

            except Exception as exc:
                logger.error("IDS runtime error: %s", exc)
