#!/usr/bin/env python3
from scapy.all import *
import time
import smtplib
from email.mime.text import MIMEText

# ================= CONFIG =================
NETWORK = "192.168.1.0/24"
KNOWN_DEVICES = set()
PORT_SCAN_THRESHOLD = 15
SCAN_TIME_WINDOW = 10  # secondes

EMAIL_ALERT = False
EMAIL_FROM = "alert@reseau.local"
EMAIL_TO = "admin@reseau.local"
SMTP_SERVER = "localhost"
# ==========================================

port_activity = {}

def send_alert(message):
    print(f"[ALERTE] {message}")

    if EMAIL_ALERT:
        msg = MIMEText(message)
        msg["Subject"] = "⚠️ Alerte intrusion réseau"
        msg["From"] = EMAIL_FROM
        msg["To"] = EMAIL_TO

        with smtplib.SMTP(SMTP_SERVER) as server:
            server.send_message(msg)

def arp_scan():
    print("[*] Scan ARP en cours...")
    ans, _ = arping(NETWORK, timeout=2, verbose=False)

    for snd, rcv in ans:
        device = (rcv.psrc, rcv.hwsrc)
        if device not in KNOWN_DEVICES:
            KNOWN_DEVICES.add(device)
            send_alert(f"Nouvel appareil détecté : IP={rcv.psrc}, MAC={rcv.hwsrc}")

def detect_port_scan(pkt):
    if pkt.haslayer(TCP) and pkt.haslayer(IP):
        src = pkt[IP].src
        dport = pkt[TCP].dport
        now = time.time()

        if src not in port_activity:
            port_activity[src] = []

        port_activity[src].append((dport, now))
        port_activity[src] = [
            p for p in port_activity[src] if now - p[1] < SCAN_TIME_WINDOW
        ]

        ports = set(p[0] for p in port_activity[src])
        if len(ports) >= PORT_SCAN_THRESHOLD:
            send_alert(f"Scan de ports suspect depuis {src} ({len(ports)} ports)")
            port_activity[src] = []

def start_sniff():
    print("[*] Surveillance du trafic réseau...")
    sniff(filter="tcp", prn=detect_port_scan, store=0)

if __name__ == "__main__":
    print("=== IDS Réseau Python ===")
    arp_scan()
    start_sniff()

