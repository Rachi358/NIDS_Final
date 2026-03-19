"""
scripts/simulate_attacks.py
-----------------------------
NIDS Attack Simulator — sends crafted Scapy packets against a target IP to
exercise all detection rules in :class:`~app.core.engine.DetectionEngine`.

Run this script **while** the main IDS is running to populate the dashboard
with realistic-looking attack data::

    python scripts/simulate_attacks.py

.. warning::
   This script sends real packets onto the network.
   Point ``TARGET_IP`` at a machine you own or a loopback address.
"""

import logging
import random
import time

from scapy.all import ICMP, IP, TCP, UDP, send  # type: ignore[import]

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
TARGET_IP = "8.8.8.8"   # Override with a local test IP if needed

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("NIDS.simulator")


# ---------------------------------------------------------------------------
# Attack simulation functions
# ---------------------------------------------------------------------------

def simulate_port_scan() -> None:
    """
    Horizontal port scan — triggers the rule-based PortScan detection.

    Sends SYN packets to 15 consecutive ports from a single source, hitting
    the ``PORTSCAN_THRESHOLD`` (default 15 unique ports in 3 s).
    """
    logger.info("1. Simulating Port Scan against %s…", TARGET_IP)
    for port in range(1000, 1015):
        send(IP(dst=TARGET_IP) / TCP(dport=port, flags="S"), verbose=False)
    logger.info("   Port Scan finished.")


def simulate_syn_flood() -> None:
    """
    SYN Flood — triggers the SYN_Flood and DDoS_SYN_Flood detection rules.

    40 SYN-only packets to port 80; ACK count stays zero, satisfying
    ``SYN > 15 and ACK <= SYN * 0.2``.
    """
    logger.info("2. Simulating SYN Flood against %s:80…", TARGET_IP)
    for _ in range(40):
        sport = random.randint(1024, 65535)
        send(IP(dst=TARGET_IP) / TCP(sport=sport, dport=80, flags="S"), verbose=False)
    logger.info("   SYN Flood finished.")


def simulate_udp_flood() -> None:
    """
    UDP/DNS Flood — triggers the DDoS_UDP_Flood detection rule.

    50 small UDP packets to port 53, mimicking a DNS query flood.
    """
    logger.info("3. Simulating UDP Flood against %s:53…", TARGET_IP)
    for _ in range(50):
        sport = random.randint(1024, 65535)
        send(
            IP(dst=TARGET_IP) / UDP(sport=sport, dport=53) / (b"X" * 32),
            verbose=False,
        )
    logger.info("   UDP Flood finished.")


def simulate_slowloris() -> None:
    """
    Slowloris — triggers the DoS_Slowloris detection rule.

    Opens a TCP connection to port 443, then drip-feeds HTTP headers with
    200 ms gaps and never sends the terminating ``\\r\\n\\r\\n``.
    """
    logger.info("4. Simulating Slowloris against %s:443…", TARGET_IP)
    sport = random.randint(1024, 65535)
    send(IP(dst=TARGET_IP) / TCP(sport=sport, dport=443, flags="S"), verbose=False)
    time.sleep(0.5)
    for payload in [
        b"GET / HTTP/1.1\r\n",
        b"Host: 127.0.0.1\r\n",
        b"User-Agent: Mozilla/5.0\r\n",
        b"Accept: text/html\r\n",
    ]:
        send(
            IP(dst=TARGET_IP) / TCP(sport=sport, dport=443, flags="PA") / payload,
            verbose=False,
        )
        time.sleep(0.3)
    logger.info("   Slowloris finished.")


def simulate_brute_force() -> None:
    """
    SSH / FTP Brute-Force — triggers the FTP-Patator detection rule.

    15 rapid SYN → ACK → PSH sequences to port 22, each carrying a
    fake credential payload.
    """
    logger.info("5. Simulating Brute-Force (SSH/FTP-Patator) against %s:22…", TARGET_IP)
    for _ in range(15):
        sport = random.randint(1024, 65535)
        send(IP(dst=TARGET_IP) / TCP(sport=sport, dport=22, flags="S"),  verbose=False)
        send(IP(dst=TARGET_IP) / TCP(sport=sport, dport=22, flags="A"),  verbose=False)
        send(
            IP(dst=TARGET_IP) / TCP(sport=sport, dport=22, flags="PA")
            / (b"root:password" + b"X" * 50),
            verbose=False,
        )
        time.sleep(0.1)
    logger.info("   Brute-Force finished.")


def simulate_icmp_flood() -> None:
    """
    ICMP Ping Flood — triggers the ICMP_Flood detection rule.

    40 ICMP Echo Request packets in rapid succession.
    """
    logger.info("6. Simulating ICMP Ping Flood against %s…", TARGET_IP)
    for _ in range(40):
        send(IP(dst=TARGET_IP) / ICMP(type=8) / (b"X" * 64), verbose=False)
    logger.info("   ICMP Flood finished.")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    logger.info("=" * 56)
    logger.info("  NIDS Advanced Attack Simulator")
    logger.info("  Dashboard: http://localhost:5000")
    logger.info("=" * 56)

    for fn, delay in [
        (simulate_port_scan,   2),
        (simulate_syn_flood,   2),
        (simulate_udp_flood,   2),
        (simulate_slowloris,   2),
        (simulate_brute_force, 2),
        (simulate_icmp_flood,  0),
    ]:
        time.sleep(delay)
        fn()

    logger.info("All simulations complete — check the dashboard in a few seconds.")
