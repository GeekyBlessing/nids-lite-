#!/usr/bin/env python3
"""
Helper functions for NIDS-Lite
"""

import json
from datetime import datetime

def save_alerts_to_json(alerts, filename="alerts.json"):
    """
    Save alerts to JSON file for later analysis
    """
    with open(filename, 'w') as f:
        json.dump(alerts, f, indent=4, default=str)

def format_timestamp():
    """
    Return formatted timestamp
    """
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def ip_to_int(ip):
    """
    Convert IP address to integer for comparison
    """
    parts = ip.split('.')
    return (int(parts[0]) << 24) + (int(parts[1]) << 16) + (int(parts[2]) << 8) + int(parts[3])