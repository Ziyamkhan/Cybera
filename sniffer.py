import os
import csv
import time
import socket
import threading
from datetime import datetime
from collections import deque

from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR

# --------------------------------------------------
# AUTOMATED DATA LOGGER SYSTEM (CSV)
# --------------------------------------------------
FOLDER_NAME = "csv_files"
FILE_NAME = os.path.join(FOLDER_NAME, "network_log.csv")

if not os.path.exists(FOLDER_NAME):
    os.makedirs(FOLDER_NAME)

if not os.path.exists(FILE_NAME):
    with open(FILE_NAME, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Time", "Source IP", "Destination IP", "Protocol", "Service"])


def log_to_csv(timestamp, src, dst, protocol, service):
    with open(FILE_NAME, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([timestamp, src, dst, protocol, service])


# --------------------------------------------------
# DARKTRACE ENGINE PACKET CORE
# --------------------------------------------------
class NetworkSnifferUI:
    """
    Pure backend packet-capture engine (no Qt/GUI code here). The GUI
    (SnifferPage in cybera.py) passes in `gui_callback`, which is called
    once per captured packet with a dict of {time, src_name, src_ip,
    dst_name, dst_ip, protocol, service, stats}.
    """

    def __init__(self, gui_callback=None):
        self.gui_callback = gui_callback
        self.packet_count = 0
        self.local_ip = socket.gethostbyname(socket.gethostname())
        self.running = False

        self.hostname_cache = {}
        self.cache_lock = threading.Lock()

        self.packet_timestamps = deque(maxlen=2000)  # Expanded window capacity

        self.stats = {
            "TOTAL": 0,
            "TCP": 0,
            "UDP": 0,
            "ICMP": 0,
            "PPS": 0
        }

        self.service_map = {
            80: "HTTP Web Traffic",
            443: "HTTPS Secure Web",
            53: "DNS Query",
            22: "SSH Secure Terminal",
            21: "FTP File Transfer",
            25: "SMTP Mail Transfer",
            465: "SMTPS Secure Mail",
            587: "SMTP Submission Port",
            993: "IMAP4 Secure Mail Recv",
            995: "POP3 Secure Mail Recv"
        }

    def async_resolve_worker(self, ip):
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            parts = hostname.split(".")
            if len(parts) >= 2:
                hostname = ".".join(parts[-2:])
        except (socket.herror, socket.gaierror, socket.timeout):
            hostname = ip

        if "1e100" in hostname or "google" in hostname:
            hostname = "google.com"
        elif "fbcdn" in hostname or "facebook" in hostname:
            hostname = "facebook.com"
        elif "instagram" in hostname:
            hostname = "instagram.com"

        with self.cache_lock:
            self.hostname_cache[ip] = hostname

    def resolve_ip(self, ip):
        if ip == self.local_ip:
            return "My PC", ip
        if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172."):
            return "LAN Node", ip

        if ip.startswith("172.217.") or ip.startswith("142.250.") or ip.startswith("142.251."):
            return "google.com", ip

        if ip.startswith("157.240.") or ip.startswith("31.13.") or ip.startswith("173.252.") or ip.startswith("69.171."):
            with self.cache_lock:
                if ip in self.hostname_cache and self.hostname_cache[ip] != "Resolving...":
                    return self.hostname_cache[ip], ip
            return "Meta Services", ip

        if ip.startswith("104.18.") or ip.startswith("104.19."):
            return "chatgpt.com", ip

        known_ips = {
            "8.8.8.8": ("Google DNS", ip),
            "1.1.1.1": ("Cloudflare DNS", ip),
            "127.0.0.1": ("Localhost", ip)
        }
        if ip in known_ips:
            return known_ips[ip]

        with self.cache_lock:
            if ip in self.hostname_cache:
                return self.hostname_cache[ip], ip
            self.hostname_cache[ip] = "Resolving..."

        threading.Thread(target=self.async_resolve_worker, args=(ip,), daemon=True).start()
        return "Resolving...", ip

    def process_packet(self, packet):
        if not self.running or not packet.haslayer(IP):
            return

        self.packet_count += 1
        ip_layer = packet[IP]

        time_str = datetime.now().strftime('%H:%M:%S')
        src_name, src_ip = self.resolve_ip(ip_layer.src)
        dst_name, dst_ip = self.resolve_ip(ip_layer.dst)

        proto = "OTHER"
        dst_port = None
        is_udp = False

        if packet.haslayer(TCP):
            proto = "TCP"
            dst_port = packet[TCP].dport
        elif packet.haslayer(UDP):
            proto = "UDP"
            dst_port = packet[UDP].dport
            is_udp = True
        elif packet.haslayer(ICMP):
            proto = "ICMP"

        service = "Unknown Service"
        if dst_port in self.service_map:
            if is_udp and dst_port == 443:
                service = "QUIC (Streaming Video)"
            else:
                service = self.service_map[dst_port]
        elif proto == "ICMP":
            service = "Ping Diagnostics"

        # Upgrade: Dynamic Deep Layer DNS QR Extraction
        if packet.haslayer(DNS) and packet.haslayer(DNSQR):
            try:
                qname = packet[DNSQR].qname.decode('utf-8', errors='ignore').strip(".")
                service = f"DNS Query: {qname}"
            except Exception:
                service = "DNS Query Lookup"

        if "Meta Services" in [src_name, dst_name] or "facebook.com" in [src_name, dst_name] or "instagram.com" in [src_name, dst_name]:
            if dst_port == 443 or is_udp:
                if not packet.haslayer(DNS):
                    service = "WhatsApp/Insta Data"
        elif "chatgpt.com" in [src_name, dst_name]:
            if not packet.haslayer(DNS):
                service = "ChatGPT Response Pipeline"

        self.stats["TOTAL"] += 1
        if proto in self.stats:
            self.stats[proto] += 1

        now = time.time()
        self.packet_timestamps.append(now)
        one_sec_ago = now - 1.0
        pps = sum(1 for t in self.packet_timestamps if t > one_sec_ago)
        self.stats["PPS"] = pps

        log_to_csv(time_str, f"{src_name} ({src_ip})", f"{dst_name} ({dst_ip})", proto, service)

        if self.gui_callback:
            self.gui_callback({
                "time": time_str,
                "src_name": src_name,
                "src_ip": src_ip,
                "dst_name": dst_name,
                "dst_ip": dst_ip,
                "protocol": proto,
                "service": service,
                "stats": self.stats
            })

    def start_sniffing(self):
        self.running = True
        sniff(prn=self.process_packet, store=False, stop_filter=lambda x: not self.running)

    def stop_sniffing(self):
        self.running = False