# app/flow_manager.py

import time
import logging
import numpy as np
from scapy.all import TCP, UDP, ICMP

logger = logging.getLogger("NIDS.flow")


class FlowManager:

    def __init__(self, flow_timeout=2):
        self.flows = {}
        self.flow_timeout = flow_timeout

    def _get_flow_key(self, packet):
        """Generate a unique flow key supporting TCP, UDP, and ICMP."""

        if "IP" not in packet:
            return None

        ip = packet["IP"]

        # TCP flow
        if TCP in packet:
            tcp = packet[TCP]
            endpoints = sorted([
                (ip.src, tcp.sport),
                (ip.dst, tcp.dport)
            ])
            return (
                endpoints[0][0],
                endpoints[1][0],
                endpoints[0][1],
                endpoints[1][1],
                "TCP"
            )

        # UDP flow
        if UDP in packet:
            udp = packet[UDP]
            endpoints = sorted([
                (ip.src, udp.sport),
                (ip.dst, udp.dport)
            ])
            return (
                endpoints[0][0],
                endpoints[1][0],
                endpoints[0][1],
                endpoints[1][1],
                "UDP"
            )

        # ICMP flow (group by sorted IPs; no ports)
        if ICMP in packet:
            endpoints = sorted([ip.src, ip.dst])
            return (
                endpoints[0],
                endpoints[1],
                0,
                0,
                "ICMP"
            )

        return None

    # ------------------------------
    # Update Flow
    def update_flow(self, packet):

        key = self._get_flow_key(packet)
        if key is None:
            return None

        current_time = time.time()

        if key not in self.flows:
            self.flows[key] = {
                "start_time": current_time,
                "last_seen": current_time,
                "fwd_packets": 0,
                "bwd_packets": 0,
                "fwd_bytes": 0,
                "bwd_bytes": 0,
                "packet_lengths": [],
                "syn_count": 0,
                "ack_count": 0,
                "fin_count": 0,
                "protocol": key[4]  # TCP / UDP / ICMP
            }

        flow = self.flows[key]
        flow["last_seen"] = current_time

        packet_length = len(packet)
        flow["packet_lengths"].append(packet_length)

        if packet["IP"].src == key[0]:
            flow["fwd_packets"] += 1
            flow["fwd_bytes"] += packet_length
        else:
            flow["bwd_packets"] += 1
            flow["bwd_bytes"] += packet_length

        # TCP flag counting (only for TCP packets)
        if TCP in packet:
            flags = packet[TCP].flags
            if flags & 0x02:
                flow["syn_count"] += 1
            if flags & 0x10:
                flow["ack_count"] += 1
            if flags & 0x01:
                flow["fin_count"] += 1

        return None

    # ------------------------------
    # Expired Flow Check
    def check_expired_flows(self):

        current_time = time.time()
        expired = []

        for key in list(self.flows.keys()):
            flow = self.flows[key]
            if current_time - flow["last_seen"] >= self.flow_timeout:
                expired.append(self._finalize_flow(key))

        return expired

    # ------------------------------
    # Finalize Flow
    def _finalize_flow(self, key):

        flow = self.flows.pop(key)

        duration = flow["last_seen"] - flow["start_time"]
        duration = max(duration, 0.001)

        total_packets = flow["fwd_packets"] + flow["bwd_packets"]
        total_bytes = flow["fwd_bytes"] + flow["bwd_bytes"]

        packet_lengths = flow["packet_lengths"]

        features = {
            "Source IP": key[0],
            "Destination IP": key[1],
            "Destination Port": key[3],
            "Protocol": flow["protocol"],
            "Flow Duration": duration,
            "Total Fwd Packets": flow["fwd_packets"],
            "Total Backward Packets": flow["bwd_packets"],
            "Total Length of Fwd Packets": flow["fwd_bytes"],
            "Total Length of Bwd Packets": flow["bwd_bytes"],
            "Flow Bytes/s": total_bytes / duration,
            "Flow Packets/s": total_packets / duration,
            "SYN Flag Count": flow["syn_count"],
            "ACK Flag Count": flow["ack_count"],
            "FIN Flag Count": flow["fin_count"],
            "Packet Length Mean": float(np.mean(packet_lengths)) if packet_lengths else 0.0,
            "Packet Length Std": float(np.std(packet_lengths)) if packet_lengths else 0.0,
            "Idle Mean": 0.0,
            "Active Mean": duration
        }

        logger.info("Flow finalized: %s:%s → %s:%s [%s]",
                     key[0], key[2], key[1], key[3], flow["protocol"])
        logger.debug("Features: %s", features)

        return features