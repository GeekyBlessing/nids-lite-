#!/usr/bin/env python3
"""
Packet capture utilities for NIDS-Lite
"""

from scapy.all import *
import time

def capture_traffic(interface, count=0, timeout=None):
    """
    Capture network traffic
    """
    packets = sniff(iface=interface, count=count, timeout=timeout)
    return packets

def get_interfaces():
    """
    Get list of available network interfaces
    """
    from scapy.arch import get_windows_if_list
    interfaces = []
    for iface in get_windows_if_list():
        interfaces.append(iface['name'])
    return interfaces