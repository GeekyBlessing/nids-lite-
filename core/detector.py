#!/usr/bin/env python3
"""
NIDS-Lite: Network Intrusion Detection System
Defensive Security Tool - Blue Team Use Only
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP, ICMP
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from collections import defaultdict
import threading
import time
import json
from colorama import init, Fore, Style

# Initialize colorama for pretty console output
init()

class ThreatDetector:
    """
    Main detection engine - analyzes network traffic for suspicious patterns
    """
    
    def __init__(self, interface="eth0", alert_callback=None):
        self.interface = interface
        self.alert_callback = alert_callback
        self.packet_count = 0
        self.start_time = datetime.now()
        
        # Data structures for analysis
        self.connections = defaultdict(int)        # Track connection attempts
        self.ip_traffic = defaultdict(lambda: {'in': 0, 'out': 0, 'last_seen': None})
        self.port_scans = defaultdict(list)        # Potential port scanning
        self.dns_queries = defaultdict(list)       # DNS monitoring
        self.known_malicious_ips = set()           # Load from threat intel
        
        # Configuration thresholds (tune these!)
        self.config = {
            'port_scan_threshold': 50,              # Ports scanned in 10 seconds
            'ddos_threshold': 1000,                  # Packets per second from same IP
            'data_exfil_threshold': 1000000,         # Bytes out in 1 minute (1MB)
            'unusual_port_threshold': 1024,          # Above this is "unusual"
            'time_window': 10                         # Seconds for analysis window
        }
        
        # Suspicious indicators
        self.suspicious_patterns = {
            'sql_injection': [b"' OR", b" UNION ", b"SELECT.*FROM", b"DROP TABLE"],
            'xss_attempts': [b"<script>", b"javascript:", b"onerror=", b"alert("],
            'path_traversal': [b"../", b"..\\", b"/etc/passwd"],
            'cmd_injection': [b"; rm ", b"| wget ", b"`wget`", b"$(wget)"]
        }
        
        print(Fore.GREEN + f"""
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   NIDS-Lite - Network Intrusion Detection System            ║
║   Version: 0.1.0                                             ║
║   Mode: Passive Monitoring on {interface}                    ║
║   Started: {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}     ║
║                                                              ║
║   🔒 DEFENSIVE SECURITY TOOL - Blue Team Use Only           ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
""" + Style.RESET_ALL)
    
    def analyze_packet(self, packet):
        """Process each packet and detect threats"""
        self.packet_count += 1
        
        # Show activity every 100 packets
        if self.packet_count % 100 == 0:
            print(Fore.CYAN + f"[✓] Analyzed {self.packet_count} packets - {datetime.now().strftime('%H:%M:%S')}" + Style.RESET_ALL)
        
        # Check if packet has IP layer
        if IP in packet:
            ip_src = packet[IP].src
            ip_dst = packet[IP].dst
            packet_size = len(packet)
            
            # Update traffic stats
            self.ip_traffic[ip_src]['out'] += packet_size
            self.ip_traffic[ip_src]['last_seen'] = datetime.now()
            self.ip_traffic[ip_dst]['in'] += packet_size
            self.ip_traffic[ip_dst]['last_seen'] = datetime.now()
            
            # Check for known malicious IPs
            if ip_src in self.known_malicious_ips:
                self.trigger_alert(
                    level="CRITICAL",
                    type="Known Malicious IP",
                    src_ip=ip_src,
                    dst_ip=ip_dst,
                    message=f"Communication with known malicious IP: {ip_src}"
                )
            
            # TCP-specific analysis
            if TCP in packet:
                self.analyze_tcp_packet(packet, ip_src, ip_dst)
            
            # UDP-specific analysis
            elif UDP in packet:
                self.analyze_udp_packet(packet, ip_src, ip_dst)
            
            # Check for data exfiltration
            self.check_data_exfiltration(ip_src, packet_size)
            
            # Check payload for attacks
            if Raw in packet:
                self.analyze_payload(packet[Raw].load, ip_src, ip_dst)
    
    def analyze_tcp_packet(self, packet, ip_src, ip_dst):
        """Analyze TCP packets for threats"""
        tcp_layer = packet[TCP]
        
        # Port scan detection
        current_time = datetime.now()
        scan_key = f"{ip_src}"
        self.port_scans[scan_key].append((tcp_layer.dport, current_time))
        
        # Clean old entries (keep last 10 seconds)
        self.port_scans[scan_key] = [
            (port, ts) for port, ts in self.port_scans[scan_key]
            if (current_time - ts).seconds <= self.config['time_window']
        ]
        
        # Check if this looks like a port scan
        unique_ports = len(set([port for port, _ in self.port_scans[scan_key]]))
        if unique_ports > self.config['port_scan_threshold']:
            self.trigger_alert(
                level="HIGH",
                type="Port Scan Detected",
                src_ip=ip_src,
                message=f"Possible port scan: {unique_ports} ports in {self.config['time_window']} seconds"
            )
            self.port_scans[scan_key] = []  # Reset to avoid repeated alerts
        
        # Check for connections to unusual ports
        if tcp_layer.dport > self.config['unusual_port_threshold']:
            self.connections[f"{ip_src}:{tcp_layer.sport}->{ip_dst}:{tcp_layer.dport}"] += 1
    
    def analyze_udp_packet(self, packet, ip_src, ip_dst):
        """Analyze UDP packets (often used for DNS attacks, DDoS)"""
        udp_layer = packet[UDP]
        
        # DNS amplification attack detection
        if udp_layer.dport == 53:  # DNS
            if Raw in packet:
                # Potential DNS tunneling detection
                if len(packet[Raw].load) > 512:  # Large DNS query
                    self.trigger_alert(
                        level="MEDIUM",
                        type="Large DNS Query",
                        src_ip=ip_src,
                        message=f"Suspiciously large DNS query: {len(packet[Raw].load)} bytes"
                    )
    
    def analyze_payload(self, payload, ip_src, ip_dst):
        """Check packet payload for attack signatures"""
        payload_lower = payload.lower()
        
        for attack_type, patterns in self.suspicious_patterns.items():
            for pattern in patterns:
                if pattern in payload_lower or pattern in payload:
                    self.trigger_alert(
                        level="HIGH",
                        type=attack_type.upper(),
                        src_ip=ip_src,
                        dst_ip=ip_dst,
                        message=f"Possible {attack_type} attempt detected"
                    )
                    return  # One alert per packet is enough
    
    def check_data_exfiltration(self, ip_src, packet_size):
        """Detect potential data theft"""
        # Simple rate-based detection
        # In production, you'd want more sophisticated analysis
        if ip_src in self.ip_traffic:
            bytes_sent = self.ip_traffic[ip_src]['out']
            if bytes_sent > self.config['data_exfil_threshold']:
                self.trigger_alert(
                    level="HIGH",
                    type="Potential Data Exfiltration",
                    src_ip=ip_src,
                    message=f"Unusual outbound traffic: {bytes_sent:,} bytes"
                )
    
    def trigger_alert(self, level, type, src_ip=None, dst_ip=None, message=""):
        """Send alert to console and callback"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        # Color-code by severity
        if level == "CRITICAL":
            color = Fore.RED + Style.BRIGHT
        elif level == "HIGH":
            color = Fore.RED
        elif level == "MEDIUM":
            color = Fore.YELLOW
        else:
            color = Fore.WHITE
        
        alert_text = (f"{color}[{timestamp}] [{level}] [{type}] {message} "
                     f"SRC: {src_ip or 'N/A'} DST: {dst_ip or 'N/A'}{Style.RESET_ALL}")
        
        print(alert_text)
        
        # Log to file
        with open('logs/alerts.log', 'a') as f:
            f.write(f"{timestamp},{level},{type},{src_ip},{dst_ip},{message}\n")
        
        # Call external callback if provided (for web dashboard, etc.)
        if self.alert_callback:
            self.alert_callback({
                'timestamp': timestamp,
                'level': level,
                'type': type,
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'message': message
            })
    
    def load_threat_intel(self, filepath='configs/malicious_ips.txt'):
        """Load known malicious IPs from file"""
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    ip = line.strip()
                    if ip and not ip.startswith('#'):
                        self.known_malicious_ips.add(ip)
            print(Fore.GREEN + f"[+] Loaded {len(self.known_malicious_ips)} malicious IPs" + Style.RESET_ALL)
        except FileNotFoundError:
            print(Fore.YELLOW + "[!] No threat intel file found - continuing without it" + Style.RESET_ALL)
    
    def get_stats(self):
        """Return current statistics"""
        return {
            'packets_analyzed': self.packet_count,
            'runtime_seconds': (datetime.now() - self.start_time).total_seconds(),
            'unique_ips': len(self.ip_traffic),
            'active_connections': len(self.connections),
            'alerts_triggered': len(open('logs/alerts.log').readlines()) if os.path.exists('logs/alerts.log') else 0
        }
    
    def start_sniffing(self):
        """Start packet capture and analysis"""
        print(Fore.GREEN + "[+] Starting packet capture..." + Style.RESET_ALL)
        print(Fore.YELLOW + "[!] Press Ctrl+C to stop\n" + Style.RESET_ALL)
        
        try:
            # Sniff packets and analyze each one
            sniff(iface=self.interface, prn=self.analyze_packet, store=False)
        except KeyboardInterrupt:
            self.stop()
        except Exception as e:
            print(Fore.RED + f"[-] Error: {e}" + Style.RESET_ALL)
    
    def stop(self):
        """Clean shutdown"""
        print(Fore.GREEN + f"""
╔══════════════════════════════════════════════════════════════╗
║                     SESSION SUMMARY                          ║
╠══════════════════════════════════════════════════════════════╣
║  Packets Analyzed: {self.packet_count:<35} ║
║  Runtime: {str(datetime.now() - self.start_time):<38} ║
║  Unique IPs Seen: {len(self.ip_traffic):<35} ║
║  Connections Tracked: {len(self.connections):<32} ║
║  Alerts Generated: {self.get_stats()['alerts_triggered']:<33} ║
╚══════════════════════════════════════════════════════════════╝
""" + Style.RESET_ALL)
        sys.exit(0)

# Run if executed directly
if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description='NIDS-Lite - Network Intrusion Detection')
    parser.add_argument('-i', '--interface', default='eth0', help='Network interface to monitor')
    parser.add_argument('--load-intel', action='store_true', help='Load threat intelligence')
    
    args = parser.parse_args()
    
    # Check if running as root (required for packet capture)
    if os.name == 'nt':  # Windows
        print(Fore.YELLOW + "[!] On Windows, you may need to run as Administrator" + Style.RESET_ALL)
    else:  # Linux/Mac
        if os.geteuid() != 0:
            print(Fore.RED + "[-] This script must be run as root (for packet capture)" + Style.RESET_ALL)
            sys.exit(1)
    
    # Create logs directory if it doesn't exist
    os.makedirs('logs', exist_ok=True)
    
    # Initialize and start detector
    detector = ThreatDetector(interface=args.interface)
    
    if args.load_intel:
        detector.load_threat_intel()
    
    detector.start_sniffing()