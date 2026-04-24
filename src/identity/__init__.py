"""
NetworkSentinel - Identity & System Module (Sector 04: Security)
System security and identity protection features
"""

from .pqc_auditor import PQCAuditor
from .behavioral_lock import BehavioralLock
from .hid_injector import HIDInjector
from .kill_switch import KillSwitch

__all__ = [
    "PQCAuditor",
    "BehavioralLock",
    "HIDInjector",
    "KillSwitch",
]