# from scapy.all import IP, TCP
# import time
# import numpy as np


# class TrafficAnalyzer:

#     def __init__(self):
#         self.flows = {}

#     def get_flow_key(self, packet):
#         return (
#             packet[IP].src,
#             packet[IP].dst,
#             packet[TCP].sport,
#             packet[TCP].dport
#         )

#     def analyze_packet(self, packet):

#         if IP not in packet or TCP not in packet:
#             return None

#         flow_key = self.get_flow_key(packet)
#         reverse_key = (
#             packet[IP].dst,
#             packet[IP].src,
#             packet[TCP].dport,
#             packet[TCP].sport
#         )

#         now = time.time()

#         if flow_key not in self.flows and reverse_key not in self.flows:
#             self.flows[flow_key] = {
#                 "start_time": now,
#                 "last_time": now,
#                 "packet_count": 0,
#                 "byte_count": 0,
#                 "fwd_packets": 0,
#                 "bwd_packets": 0,
#                 "fwd_bytes": 0,
#                 "bwd_bytes": 0,
#                 "syn_count": 0,
#                 "ack_count": 0,
#                 "fin_count": 0,
#                 "packet_sizes": []
#             }

#         if flow_key in self.flows:
#             flow = self.flows[flow_key]
#             direction = "fwd"
#         else:
#             flow = self.flows[reverse_key]
#             direction = "bwd"

#         flow["packet_count"] += 1
#         flow["byte_count"] += len(packet)
#         flow["last_time"] = now
#         flow["packet_sizes"].append(len(packet))

#         if direction == "fwd":
#             flow["fwd_packets"] += 1
#             flow["fwd_bytes"] += len(packet)
#         else:
#             flow["bwd_packets"] += 1
#             flow["bwd_bytes"] += len(packet)

#         flags = packet[TCP].flags

#         if flags & 0x02:
#             flow["syn_count"] += 1
#         if flags & 0x10:
#             flow["ack_count"] += 1
#         if flags & 0x01:
#             flow["fin_count"] += 1

#         duration = flow["last_time"] - flow["start_time"]

#         if flow["packet_count"] < 10:
#             return None

#         if duration == 0:
#             duration = 1e-6

#         features = {
#             "Destination Port": packet[TCP].dport,
#             "Flow Duration": duration,
#             "Total Fwd Packets": flow["fwd_packets"],
#             "Total Backward Packets": flow["bwd_packets"],
#             "Total Length of Fwd Packets": flow["fwd_bytes"],
#             "Total Length of Bwd Packets": flow["bwd_bytes"],
#             "Flow Bytes/s": flow["byte_count"] / duration,
#             "Flow Packets/s": flow["packet_count"] / duration,
#             "SYN Flag Count": flow["syn_count"],
#             "ACK Flag Count": flow["ack_count"],
#             "FIN Flag Count": flow["fin_count"],
#             "Packet Length Mean": np.mean(flow["packet_sizes"]),
#             "Packet Length Std": np.std(flow["packet_sizes"]),
#             "Idle Mean": 0,
#             "Active Mean": duration
#         }

#         return features
