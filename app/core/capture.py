"""
app/core/capture.py
--------------------
Live packet capture component for the NIDS system.

Uses Scapy's :func:`sniff` to capture IP packets (TCP, UDP, ICMP) from
a specified network interface and places them into a thread-safe queue
for downstream processing by :class:`~app.core.flows.FlowManager`.
"""

import logging
import queue
import threading

from scapy.all import ICMP, IP, TCP, UDP, sniff  # type: ignore[import]

logger = logging.getLogger("NIDS.capture")


class PacketCapture:
    """
    Captures live network packets from a specified interface.

    Spawns a background daemon thread that runs :func:`scapy.all.sniff`.
    Filtered packets (IP + TCP/UDP/ICMP) are placed onto ``packet_queue``
    for consumption by the IDS main loop.

    Attributes:
        packet_queue: Thread-safe queue of captured Scapy packets.
        _stop_event:  Threading event used to cleanly terminate the sniffer.
        _thread:      Background capture thread (daemon).
    """

    def __init__(self) -> None:
        self.packet_queue: queue.Queue = queue.Queue()
        self._stop_event: threading.Event = threading.Event()
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------------
    # Packet callback
    # ------------------------------------------------------------------

    def _on_packet(self, packet) -> None:
        """
        Scapy callback invoked for every captured frame.

        Filters to IP packets carrying TCP, UDP, or ICMP and enqueues
        them for processing.  Non-matching frames are silently dropped.

        Args:
            packet: Raw Scapy packet object.
        """
        if IP in packet and (TCP in packet or UDP in packet or ICMP in packet):
            logger.debug("Captured: %s", packet.summary())
            self.packet_queue.put(packet)

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start_capture(self, interface: str) -> None:
        """
        Begin sniffing on *interface* in a background daemon thread.

        Args:
            interface: System name of the network interface to sniff on
                       (e.g. ``"eth0"`` or ``"Wi-Fi"``).
        """
        logger.info("Starting packet capture on interface: %s", interface)

        def _capture_loop() -> None:
            sniff(
                iface=interface,
                prn=self._on_packet,
                store=False,
                stop_filter=lambda _: self._stop_event.is_set(),
            )

        self._thread = threading.Thread(target=_capture_loop, daemon=True, name="PacketCapture")
        self._thread.start()

    def stop(self) -> None:
        """Signal the sniffer to stop and wait for the thread to exit."""
        logger.info("Stopping packet capture…")
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
