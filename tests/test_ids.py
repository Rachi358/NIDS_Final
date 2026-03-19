"""
tests/test_ids.py
------------------
Unit tests for the SENTINEL NIDS core components.

Tests are intentionally isolated from the network and filesystem:
  - :class:`TestFlowManager`     — pure packet-processing logic
  - :class:`TestDetectionEngine` — rule-based and ML detection (model mocked)

Run::

    python -m pytest tests/ -v
"""

import time
import unittest
from unittest.mock import MagicMock, patch

import numpy as np
from scapy.all import ICMP, IP, TCP, UDP  # type: ignore[import]

# Updated imports — components now live under app.core and app.db subpackages
from app.core.flows  import FlowManager
from app.core.engine import DetectionEngine


# ===========================================================================
# FlowManager tests
# ===========================================================================

class TestFlowManager(unittest.TestCase):
    """Tests for :class:`~app.core.flows.FlowManager` packet processing and feature extraction."""

    def setUp(self) -> None:
        """Create a FlowManager with a short timeout for fast test cycles."""
        self.fm = FlowManager(flow_timeout=0.5)

    def _feed_and_expire(self, packets: list, sleep: float = 0.6) -> list:
        """
        Feed *packets* into the FlowManager, wait for expiry, and return features.

        Args:
            packets: List of Scapy packets to inject.
            sleep:   Seconds to wait so that the flow timeout elapses.

        Returns:
            List of feature dicts from :meth:`~app.core.flows.FlowManager.check_expired_flows`.
        """
        for pkt in packets:
            self.fm.update_flow(pkt)
        time.sleep(sleep)
        return self.fm.check_expired_flows()

    # ------------------------------------------------------------------
    # TCP
    # ------------------------------------------------------------------

    def test_tcp_normal_traffic(self) -> None:
        """Normal TCP bidirectional traffic produces a valid feature dict."""
        packets = [
            IP(src="192.168.1.1", dst="192.168.1.2") / TCP(sport=1234, dport=80, flags="A"),
            IP(src="192.168.1.2", dst="192.168.1.1") / TCP(sport=80, dport=1234, flags="A"),
        ]
        flows = self._feed_and_expire(packets)
        self.assertEqual(len(flows), 1)
        f = flows[0]
        self.assertIn("Source IP", f)
        self.assertIn("Destination Port", f)
        self.assertGreater(f["Total Fwd Packets"] + f["Total Backward Packets"], 0)

    # ------------------------------------------------------------------
    # UDP
    # ------------------------------------------------------------------

    def test_udp_flow(self) -> None:
        """UDP packets are tracked and produce protocol-correct features."""
        packets = [
            IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=5000, dport=53),
            IP(src="10.0.0.2", dst="10.0.0.1") / UDP(sport=53,   dport=5000),
        ]
        flows = self._feed_and_expire(packets)
        self.assertEqual(len(flows), 1)
        f = flows[0]
        self.assertEqual(f["Protocol"], "UDP")
        self.assertEqual(f["SYN Flag Count"], 0)   # UDP has no SYN

    # ------------------------------------------------------------------
    # ICMP
    # ------------------------------------------------------------------

    def test_icmp_flow(self) -> None:
        """ICMP packets are tracked with zero ports in the flow key."""
        packets = [
            IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=8),
            IP(src="10.0.0.2", dst="10.0.0.1") / ICMP(type=0),
        ]
        flows = self._feed_and_expire(packets)
        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["Protocol"], "ICMP")


# ===========================================================================
# DetectionEngine tests
# ===========================================================================

class TestDetectionEngine(unittest.TestCase):
    """Tests for :class:`~app.core.engine.DetectionEngine` rule-based and ML detection."""

    @patch("app.core.engine.joblib.load", return_value=None)
    def setUp(self, _mock_load) -> None:
        """Instantiate a DetectionEngine with no real model loaded."""
        self.engine = DetectionEngine()
        self.engine.model = None   # Ensure tests run without an actual pkl file

    def _make_features(self, **overrides) -> dict:
        """
        Build a baseline benign feature dict with optional field overrides.

        Returns:
            Feature dictionary compatible with :meth:`~app.core.engine.DetectionEngine.detect_threats`.
        """
        base = {
            "Source IP":                   "192.168.1.1",
            "Destination IP":              "192.168.1.2",
            "Destination Port":            80,
            "Flow Duration":               1.0,
            "Total Fwd Packets":           5,
            "Total Backward Packets":      3,
            "Total Length of Fwd Packets": 500,
            "Total Length of Bwd Packets": 300,
            "Flow Bytes/s":                800.0,
            "Flow Packets/s":              8.0,
            "SYN Flag Count":              1,
            "ACK Flag Count":              5,
            "FIN Flag Count":              1,
            "Packet Length Mean":          100.0,
            "Packet Length Std":           10.0,
            "Idle Mean":                   0.0,
            "Active Mean":                 1.0,
            "Protocol":                    "TCP",
        }
        base.update(overrides)
        return base

    # ------------------------------------------------------------------
    # Rule-based tests
    # ------------------------------------------------------------------

    def test_no_threat_normal_traffic(self) -> None:
        """Baseline (benign) features produce zero threats."""
        threats = self.engine.detect_threats(self._make_features())
        self.assertEqual(threats, [])

    def test_syn_flood_detection(self) -> None:
        """High SYN with near-zero ACK triggers the SYN_Flood rule."""
        features = self._make_features(**{"SYN Flag Count": 30, "ACK Flag Count": 0})
        types = [t["attack_type"] for t in self.engine.detect_threats(features)]
        self.assertIn("SYN_Flood", types)

    def test_port_scan_detection(self) -> None:
        """Accessing ≥15 unique ports from one IP within the time window triggers PortScan."""
        for port in range(1, 16):
            features = self._make_features(
                **{"Source IP": "10.0.0.99", "Destination Port": port}
            )
            threats = self.engine.detect_threats(features)
        types = [t["attack_type"] for t in threats]
        self.assertIn("PortScan", types)

    # ------------------------------------------------------------------
    # ML path
    # ------------------------------------------------------------------

    @patch("app.core.engine.joblib.load")
    def test_ml_predict_proba(self, mock_load) -> None:
        """ML path uses predict_proba and returns real confidence scores."""
        mock_model = MagicMock()
        mock_model.classes_        = np.array(["BENIGN", "DDoS"])
        mock_model.predict_proba.return_value = np.array([[0.1, 0.9]])
        mock_load.return_value = mock_model

        engine  = DetectionEngine()
        threats = engine.detect_threats(self._make_features())

        ml_threats = [t for t in threats if t["type"] == "supervised_attack"]
        self.assertGreaterEqual(len(ml_threats), 1)
        self.assertAlmostEqual(ml_threats[0]["confidence"], 0.9, places=2)
        self.assertEqual(ml_threats[0]["attack_type"], "DDoS")


if __name__ == "__main__":
    unittest.main()