import time
import random
import threading
from scapy.all import IP, TCP, UDP, ICMP, send

TARGET_IP = "8.8.8.8"


def simulate_port_scan():
    """Rule-based: >=10 unique ports from 1 source in 5 seconds -> PortScan"""
    print(f"[+] 1. Simulating Port Scan against {TARGET_IP}...")
    for port in range(1000, 1015):
        pkt = IP(dst=TARGET_IP) / TCP(dport=port, flags="S")
        send(pkt, verbose=0)
    print("[-] Port Scan finished.\n")


def simulate_syn_flood():
    """Rule-based: >15 SYN packets and low ACK -> SYN_Flood"""
    print(f"[+] 2. Simulating SYN Flood against {TARGET_IP}:80...")
    for _ in range(40):
        sport = random.randint(1024, 65535)
        pkt = IP(dst=TARGET_IP) / TCP(sport=sport, dport=80, flags="S")
        send(pkt, verbose=0)
    print("[-] SYN Flood finished.\n")


def simulate_udp_flood():
    """ML-based: High volume of UDP packets (Bot/DDoS profile)"""
    print(f"[+] 3. Simulating UDP Flood/Bot traffic against {TARGET_IP}:53...")
    for _ in range(50):
        sport = random.randint(1024, 65535)
        # Small payload like a DNS query flood
        pkt = IP(dst=TARGET_IP) / UDP(sport=sport, dport=53) / (b"X" * 32)
        send(pkt, verbose=0)
    print("[-] UDP Flood finished.\n")


def simulate_slowloris():
    """ML-based: Slow TCP connections, small packets, long duration (DoS slowloris)"""
    print(f"[+] 4. Simulating Slowloris (slow HTTP headers) against {TARGET_IP}:443...")
    sport = random.randint(1024, 65535)
    
    # Initial connection
    send(IP(dst=TARGET_IP) / TCP(sport=sport, dport=443, flags="S"), verbose=0)
    time.sleep(0.5)
    
    # Send headers painfully slowly (1 packet every 0.1s)
    payloads = [
        b"GET / HTTP/1.1\r\n",
        b"Host: 127.0.0.1\r\n",
        b"User-Agent: Mozilla/5.0\r\n",
        b"Accept: text/html\r\n"
    ]
    for p in payloads:
        send(IP(dst=TARGET_IP) / TCP(sport=sport, dport=443, flags="PA") / p, verbose=0)
        time.sleep(0.3)
    
    # Never sending the final \r\n\r\n
    print("[-] Slowloris finished.\n")


def simulate_brute_force():
    """ML-based: Repeated mid-sized TCP packets (SSH/FTP Patator)"""
    print(f"[+] 5. Simulating Brute Force (SSH/FTP-Patator style) against {TARGET_IP}:22...")
    for _ in range(15):
        sport = random.randint(1024, 65535)
        # Simulate connection setup + auth attempt
        send(IP(dst=TARGET_IP) / TCP(sport=sport, dport=22, flags="S"), verbose=0)
        send(IP(dst=TARGET_IP) / TCP(sport=sport, dport=22, flags="A"), verbose=0)
        send(IP(dst=TARGET_IP) / TCP(sport=sport, dport=22, flags="PA") / (b"root:password" + b"X" * 50), verbose=0)
        time.sleep(0.1)
    print("[-] Brute Force finished.\n")

def simulate_icmp_flood():
    """Simulate a Ping Flood (ICMP DoS attack)"""
    print(f"[+] 6. Simulating ICMP Ping Flood against {TARGET_IP}...")
    for _ in range(40):
        # Type 8 is Echo Request
        pkt = IP(dst=TARGET_IP) / ICMP(type=8) / (b"X" * 64)
        send(pkt, verbose=0)
    print("[-] ICMP Flood finished.\n")

if __name__ == "__main__":
    print("==================================================")
    print("      NIDS Advanced Attack Simulator")
    print("      (Sends mock traffic outwards)")
    print("==================================================\n")
    
    time.sleep(2)
    simulate_port_scan()
    
    time.sleep(2)
    simulate_syn_flood()
    
    time.sleep(2) 
    simulate_udp_flood()
    
    time.sleep(2)
    simulate_slowloris()
    
    time.sleep(2)
    simulate_brute_force()

    time.sleep(2)
    simulate_icmp_flood()
    
    print("[!] All simulations deployed. Check the Dashboard (http://localhost:5000) in a few seconds!")
