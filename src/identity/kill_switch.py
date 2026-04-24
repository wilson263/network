"""
NetworkSentinel - Automated Kill-Switch
One-tap emergency shutdown of all network interfaces if a breach is detected
"""

import subprocess
import threading
import time
from typing import Dict, List, Optional, Callable
from dataclasses import dataclass, field
from datetime import datetime

from ..core.logger import get_logger


@dataclass
class InterfaceState:
    """State of a network interface"""
    name: str
    is_up: bool
    ip_address: Optional[str]
    mac_address: Optional[str]
    was_active: bool = True


@dataclass
class KillSwitchEvent:
    """Event log for kill switch actions"""
    timestamp: datetime
    action: str  # activated, deactivated, interface_disabled
    trigger: str  # manual, auto_detect, anomaly
    interfaces_affected: List[str] = field(default_factory=list)
    details: str = ""


class KillSwitch:
    """
    Automated Kill-Switch
    Emergency shutdown of all network interfaces to contain breaches
    """
    
    def __init__(self):
        """Initialize kill switch"""
        self.logger = get_logger()
        self.is_armed: bool = False
        self.is_active: bool = False
        self._stop_event = threading.Event()
        self._monitor_thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable] = []
        
        # Saved interface states for restoration
        self.saved_states: Dict[str, InterfaceState] = {}
        
        # Event log
        self.events: List[KillSwitchEvent] = []
        
        # Auto-trigger thresholds
        self.auto_trigger_enabled: bool = True
        self.packet_rate_threshold: int = 10000  # packets/sec
        self.anomaly_score_threshold: float = 0.9
        
        self.logger.info("Kill Switch initialized")
    
    def arm(self):
        """Arm the kill switch (enable auto-trigger)"""
        self.is_armed = True
        self.logger.warning("Kill Switch ARMED - auto-trigger enabled")
        self._log_event('armed', 'manual', [], 'Kill switch armed')
    
    def disarm(self):
        """Disarm the kill switch"""
        self.is_armed = False
        self.logger.info("Kill Switch DISARMED")
        self._log_event('disarmed', 'manual', [], 'Kill switch disarmed')
    
    def activate(self, trigger: str = 'manual') -> bool:
        """
        Activate kill switch - disable all network interfaces
        
        Args:
            trigger: What triggered the activation
            
        Returns:
            True if successful
        """
        if self.is_active:
            return False
        
        self.is_active = True
        self._stop_event.clear()
        affected_interfaces = []
        
        try:
            # Save current state before disabling
            self._save_interface_states()
            
            # Get all network interfaces
            interfaces = self._get_interfaces()
            
            for interface in interfaces:
                try:
                    self._disable_interface(interface)
                    affected_interfaces.append(interface)
                    self.logger.warning(f"Disabled interface: {interface}")
                except Exception as e:
                    self.logger.error(f"Failed to disable {interface}: {e}")
            
            # Disable Wi-Fi specifically
            self._disable_wifi()
            
            # Disable Bluetooth
            self._disable_bluetooth()
            
            self._log_event('activated', trigger, affected_interfaces,
                          f'Emergency shutdown: {len(affected_interfaces)} interfaces disabled')
            
            # Notify callbacks
            self._notify_callbacks('kill_switch_activated', {
                'trigger': trigger,
                'interfaces': affected_interfaces,
                'timestamp': datetime.now().isoformat()
            })
            
            return True
            
        except Exception as e:
            self.logger.error(f"Kill switch activation failed: {e}")
            return False
    
    def deactivate(self) -> bool:
        """
        Deactivate kill switch - restore network interfaces
        
        Returns:
            True if successful
        """
        if not self.is_active:
            return True
        
        try:
            restored = []
            
            # Restore saved interface states
            for name, state in self.saved_states.items():
                try:
                    if state.was_active:
                        self._enable_interface(name)
                        restored.append(name)
                        self.logger.info(f"Restored interface: {name}")
                except Exception as e:
                    self.logger.error(f"Failed to restore {name}: {e}")
            
            # Re-enable Wi-Fi
            self._enable_wifi()
            
            # Re-enable Bluetooth
            self._enable_bluetooth()
            
            self.is_active = False
            self._log_event('deactivated', 'manual', restored,
                          f'Restored {len(restored)} interfaces')
            
            # Notify callbacks
            self._notify_callbacks('kill_switch_deactivated', {
                'restored_interfaces': restored,
                'timestamp': datetime.now().isoformat()
            })
            
            return True
            
        except Exception as e:
            self.logger.error(f"Kill switch deactivation failed: {e}")
            return False
    
    def start_monitoring(self, callback: Optional[Callable] = None) -> bool:
        """Start monitoring for auto-trigger conditions"""
        if self._monitor_thread and self._monitor_thread.is_alive():
            return False
        
        self._stop_event.clear()
        
        if callback:
            self._callbacks.append(callback)
        
        self._monitor_thread = threading.Thread(target=self._monitor_loop)
        self._monitor_thread.start()
        
        self.logger.info("Started kill switch monitoring")
        return True
    
    def _monitor_loop(self):
        """Monitoring loop for auto-trigger"""
        try:
            while not self._stop_event.is_set():
                if self.is_armed and not self.is_active:
                    # Check for trigger conditions
                    if self._check_trigger_conditions():
                        self.activate(trigger='auto_detect')
                
                self._stop_event.wait(1.0)
        except Exception as e:
            self.logger.error(f"Kill switch monitoring error: {e}")
    
    def _check_trigger_conditions(self) -> bool:
        """Check if auto-trigger conditions are met"""
        # This would integrate with the anomaly engine
        # For now, return False (manual trigger only)
        return False
    
    def _get_interfaces(self) -> List[str]:
        """Get list of network interfaces"""
        interfaces = []
        try:
            import netifaces
            interfaces = netifaces.interfaces()
        except ImportError:
            # Fallback to subprocess
            result = subprocess.run(
                ["ip", "-o", "link", "show"],
                capture_output=True,
                text=True
            )
            for line in result.stdout.splitlines():
                parts = line.split(": ")
                if len(parts) > 1:
                    interfaces.append(parts[1].split("@")[0])
        return interfaces
    
    def _save_interface_states(self):
        """Save current interface states"""
        self.saved_states.clear()
        
        for interface in self._get_interfaces():
            try:
                state = self._get_interface_state(interface)
                if state:
                    self.saved_states[interface] = state
            except Exception:
                pass
    
    def _get_interface_state(self, interface: str) -> Optional[InterfaceState]:
        """Get state of a specific interface"""
        try:
            # Check if interface is up
            result = subprocess.run(
                f"ip link show {interface}".split(),
                capture_output=True,
                text=True
            )
            
            is_up = "state UP" in result.stdout
            mac = None
            
            # Get MAC address
            for part in result.stdout.split():
                if len(part.split(":")) == 6:
                    mac = part
                    break
            
            # Get IP address
            ip = None
            result = subprocess.run(
                f"ip addr show {interface}".split(),
                capture_output=True,
                text=True
            )
            for line in result.stdout.splitlines():
                if "inet " in line:
                    ip = line.split()[1].split("/")[0]
                    break
            
            return InterfaceState(
                name=interface,
                is_up=is_up,
                ip_address=ip,
                mac_address=mac,
                was_active=is_up
            )
        except Exception:
            return None
    
    def _disable_interface(self, interface: str):
        """Disable a network interface"""
        subprocess.run(
            f"ip link set {interface} down".split(),
            capture_output=True
        )
    
    def _enable_interface(self, interface: str):
        """Enable a network interface"""
        subprocess.run(
            f"ip link set {interface} up".split(),
            capture_output=True
        )
    
    def _disable_wifi(self):
        """Disable Wi-Fi"""
        subprocess.run(["rfkill", "block", "wifi"], capture_output=True)
    
    def _enable_wifi(self):
        """Enable Wi-Fi"""
        subprocess.run(["rfkill", "unblock", "wifi"], capture_output=True)
    
    def _disable_bluetooth(self):
        """Disable Bluetooth"""
        subprocess.run(["rfkill", "block", "bluetooth"], capture_output=True)
    
    def _enable_bluetooth(self):
        """Enable Bluetooth"""
        subprocess.run(["rfkill", "unblock", "bluetooth"], capture_output=True)
    
    def _log_event(self, action: str, trigger: str,
                  interfaces: List[str], details: str):
        """Log a kill switch event"""
        event = KillSwitchEvent(
            timestamp=datetime.now(),
            action=action,
            trigger=trigger,
            interfaces_affected=interfaces,
            details=details
        )
        self.events.append(event)
    
    def add_callback(self, callback: Callable):
        """Add callback for events"""
        self._callbacks.append(callback)
    
    def remove_callback(self, callback: Callable):
        """Remove callback"""
        if callback in self._callbacks:
            self._callbacks.remove(callback)
    
    def _notify_callbacks(self, event: str, data: dict):
        """Notify callbacks"""
        for callback in self._callbacks:
            try:
                callback(event, data)
            except Exception as e:
                self.logger.error(f"Callback error: {e}")
    
    def get_status(self) -> dict:
        """Get current kill switch status"""
        return {
            "is_armed": self.is_armed,
            "is_active": self.is_active,
            "saved_interfaces": len(self.saved_states),
            "total_events": len(self.events),
            "last_event": self.events[-1].__dict__ if self.events else None,
        }
    
    def get_event_log(self) -> List[Dict]:
        """Get event log"""
        return [
            {
                'timestamp': e.timestamp.isoformat(),
                'action': e.action,
                'trigger': e.trigger,
                'interfaces': e.interfaces_affected,
                'details': e.details,
            }
            for e in self.events
        ]