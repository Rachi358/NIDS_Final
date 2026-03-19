# app/packet_capture.py

import logging
import threading
import queue
from scapy.all import sniff, IP, TCP, UDP, ICMP

logger = logging.getLogger("NIDS.capture")


class PacketCapture:
    def __init__(self):
        self.packet_queue = queue.Queue()
        self.stop_capture = threading.Event()

    def packet_callback(self, packet):
        if IP in packet:
            if TCP in packet or UDP in packet or ICMP in packet:
                logger.debug("Packet: %s", packet.summary())
                self.packet_queue.put(packet)

    def start_capture(self, interface="eth0"):
        def capture_thread():
            sniff(
                iface=interface,
                prn=self.packet_callback,
                store=0,
                stop_filter=lambda _: self.stop_capture.is_set()
            )

        self.capture_thread = threading.Thread(
            target=capture_thread, daemon=True
        )
        self.capture_thread.start()

    def stop(self):
        self.stop_capture.set()
        self.capture_thread.join()
