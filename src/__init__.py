"""
NetworkSentinel - Advanced Networking Security Application
College Major Project

A comprehensive network security auditing and analysis tool with:
- Multi-protocol network scanning (ARP, BLE, Wi-Fi)
- Security testing capabilities (Deauth, Beacon Flood, MitM simulation)
- AI-powered anomaly detection
- Post-quantum cryptography auditing
- Real-time threat analysis

Author: College Major Project
Version: 1.0.0
"""

__version__ = "1.0.0"
__author__ = "NetworkSentinel Team"
__description__ = "Advanced Networking Security Application"

# Core modules
from .core.engine import NetworkEngine
from .core.privilege import PrivilegeManager
from .core.logger import SentinelLogger

__all__ = [
    "NetworkEngine",
    "PrivilegeManager", 
    "SentinelLogger",
]