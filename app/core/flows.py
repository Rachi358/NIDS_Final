"""
app/core/flows.py
------------------
Bidirectional network-flow tracking for the NIDS pipeline.

:class:`FlowManager` aggregates raw packets into stateful flow records,
keyed by the 5-tuple ``(src_ip, dst_ip, src_port, dst_port, protocol)``.
When a flow has been idle for longer than *flow_timeout* seconds it is
finalised into a feature dictionary ready for threat detection.
"""

import logging
import time
from typing import Any

import numpy as np
from scapy.all import ICMP, TCP, UDP  # type: ignore[import]

logger = logging.getLogger("NIDS.flow")

# ------------------------------------------------------------------
# Type alias
# ------------------------------------------------------------------
FlowKey = tuple[str, str, int, int, str]
FlowRecord = dict[str, Any]
Features = dict[str, Any]


class FlowManager:
    """
    Tracks and finalises bidirectional network flows.

    Each unique 5-tuple (src IP, dst IP, src port, dst port, protocol)
    maps to a :class:`FlowRecord` that accumulates packet-level statistics.
    On expiry the record is converted to a **feature dictionary** compatible
    with :class:`~app.core.engine.DetectionEngine`.

    Args:
        flow_timeout: Seconds of inactivity after which a flow is finalised.
    """

    def __init__(self, flow_timeout: float = 2.0) -> None:
        self.flows: dict[FlowKey, FlowRecord] = {}
        self.flow_timeout: float = flow_timeout

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _get_flow_key(self, packet) -> FlowKey | None:
        """
        Derive a canonical, direction-independent flow key from *packet*.

        Returns ``None`` for non-IP frames or unsupported protocols.

        Args:
            packet: Scapy packet object.

        Returns:
            A 5-tuple ``(ip_a, ip_b, port_a, port_b, protocol)`` where *a*
            is always the lexicographically smaller IP, or ``None``.
        """
        if "IP" not in packet:
            return None

        ip = packet["IP"]

        if TCP in packet:
            tcp = packet[TCP]
            (a, b) = sorted([(ip.src, tcp.sport), (ip.dst, tcp.dport)])
            return (a[0], b[0], a[1], b[1], "TCP")

        if UDP in packet:
            udp = packet[UDP]
            (a, b) = sorted([(ip.src, udp.sport), (ip.dst, udp.dport)])
            return (a[0], b[0], a[1], b[1], "UDP")

        if ICMP in packet:
            (src, dst) = sorted([ip.src, ip.dst])
            return (src, dst, 0, 0, "ICMP")

        return None

    def _new_flow_record(self, key: FlowKey, timestamp: float) -> FlowRecord:
        """Create a blank flow record for a newly seen flow key."""
        return {
            "start_time":      timestamp,
            "last_seen":       timestamp,
            "fwd_packets":     0,
            "bwd_packets":     0,
            "fwd_bytes":       0,
            "bwd_bytes":       0,
            "packet_lengths":  [],
            "syn_count":       0,
            "ack_count":       0,
            "fin_count":       0,
            "protocol":        key[4],
        }

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def update_flow(self, packet) -> None:
        """
        Add *packet* to its corresponding flow record, creating one if needed.

        Args:
            packet: Scapy packet captured by :class:`~app.core.capture.PacketCapture`.
        """
        key = self._get_flow_key(packet)
        if key is None:
            return

        ts = time.time()
        if key not in self.flows:
            self.flows[key] = self._new_flow_record(key, ts)

        flow = self.flows[key]
        flow["last_seen"] = ts

        pkt_len = len(packet)
        flow["packet_lengths"].append(pkt_len)

        if packet["IP"].src == key[0]:
            flow["fwd_packets"] += 1
            flow["fwd_bytes"] += pkt_len
        else:
            flow["bwd_packets"] += 1
            flow["bwd_bytes"] += pkt_len

        # TCP flag accounting
        if TCP in packet:
            flags = packet[TCP].flags
            if flags & 0x02:
                flow["syn_count"] += 1
            if flags & 0x10:
                flow["ack_count"] += 1
            if flags & 0x01:
                flow["fin_count"] += 1

    def check_expired_flows(self) -> list[Features]:
        """
        Identify and finalise all flows that have been idle beyond *flow_timeout*.

        Returns:
            A list of feature dictionaries, one per expired flow, ready for
            threat detection.
        """
        now = time.time()
        return [
            self._finalise_flow(key)
            for key, flow in list(self.flows.items())
            if now - flow["last_seen"] >= self.flow_timeout
        ]

    def _finalise_flow(self, key: FlowKey) -> Features:
        """
        Remove *key* from the active flow table and return its feature dict.

        Args:
            key: The 5-tuple flow identifier.

        Returns:
            Feature dictionary compatible with :class:`~app.core.engine.DetectionEngine`.
        """
        flow = self.flows.pop(key)
        duration = max(flow["last_seen"] - flow["start_time"], 1e-3)
        total_packets = flow["fwd_packets"] + flow["bwd_packets"]
        total_bytes   = flow["fwd_bytes"]   + flow["bwd_bytes"]
        lengths = flow["packet_lengths"]

        features: Features = {
            "Source IP":                      key[0],
            "Destination IP":                 key[1],
            "Destination Port":               key[3],
            "Protocol":                       flow["protocol"],
            "Flow Duration":                  duration,
            "Total Fwd Packets":              flow["fwd_packets"],
            "Total Backward Packets":         flow["bwd_packets"],
            "Total Length of Fwd Packets":    flow["fwd_bytes"],
            "Total Length of Bwd Packets":    flow["bwd_bytes"],
            "Flow Bytes/s":                   total_bytes   / duration,
            "Flow Packets/s":                 total_packets / duration,
            "SYN Flag Count":                 flow["syn_count"],
            "ACK Flag Count":                 flow["ack_count"],
            "FIN Flag Count":                 flow["fin_count"],
            "Packet Length Mean":             float(np.mean(lengths)) if lengths else 0.0,
            "Packet Length Std":              float(np.std(lengths))  if lengths else 0.0,
            "Idle Mean":                      0.0,
            "Active Mean":                    duration,
        }

        logger.info(
            "Flow finalised: %s:%s → %s:%s [%s]",
            key[0], key[2], key[1], key[3], flow["protocol"],
        )
        logger.debug("Features: %s", features)
        return features
