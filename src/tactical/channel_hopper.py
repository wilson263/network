"""
NetworkSentinel - Channel Hopping Sync
Automatically stays in sync with target's frequency during security audits
"""

import threading
import time
from typing import Dict, List, Optional, Callable, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, conf, sniff, sendp
)

from ..core.logger import get_logger


class HopMode(Enum):
    """Channel hopping modes"""
    SEQUENTIAL = "sequential"  # 1 -> 11 -> 1 -> ...
    RANDOM = "random"
    TARGET_TRACKING = "target_tracking"  # Follow specific target
    ALL_CHANNELS = "all_channels"  # Include 5GHz channels


@dataclass
class ChannelInfo:
    """Information about a Wi-Fi channel"""
    channel: int
    frequency: int  # MHz
    band: str  # 2.4GHz or 5GHz
    is_dfs: bool = False  # Dynamic Frequency Selection


class ChannelHopper:
    """
    Channel Hopping Sync
    Automatically hops between Wi-Fi channels to monitor or follow targets
    """
    
    # 2.4GHz channels (1-14)
    CHANNELS_24 = {
        1: 2412, 2: 2417, 3: 2422, 4: 2427, 5: 2432,
        6: 2437, 7: 2442, 8: 2447, 9: 2452, 10: 2457,
        11: 2462, 12: 2467, 13: 2472, 14: 2484
    }
    
    # 5GHz channels (36-165)
    CHANNELS_5 = {
        36: 5180, 40: 5200, 44: 5220, 48: 5240,
        52: 5260, 56: 5280, 60: 5300, 64: 5320,
        100: 5500, 104: 5520, 108: 5540, 112: 5560,
        116: 5580, 120: 5600, 124: 5620, 128: 5640,
        132: 5660, 136: 5680, 140: 5700,
        149: 5745, 153: 5765, 157: 5785, 161: 5805, 165: 5825
    }
    
    # DFS channels (require Dynamic Frequency Selection)
    DFS_CHANNELS = {52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140}
    
    def __init__(self, interface: Optional[str] = None):
        """
        Initialize channel hopper
        
        Args:
            interface: Wi-Fi interface to use
        """
        self.interface = interface
        self.logger = get_logger()
        self.is_hopping: bool = False
        self._stop_event = threading.Event()
        self._hop_thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable] = []
        
        # Current state
        self.current_channel: int = 1
        self.current_frequency: int = 2412
        self.target_bssid: Optional[str] = None
        self.target_channel: Optional[int] = None
        
        # Statistics
        self.hops: int = 0
        self.networks_found: Dict[str, Dict] = {}
        self.hop_start_time: Optional[datetime] = None
        
        # Initialize interface
        self._init_interface()
    
    def _init_interface(self):
        """Initialize Wi-Fi interface"""
        try:
            if self.interface:
                conf.iface = self.interface
            else:
                self.interface = conf.iface
        except Exception as e:
            self.logger.error(f"Failed to initialize interface: {e}")
    
    def start_hopping(self, mode: HopMode = HopMode.SEQUENTIAL,
                     dwell_time: float = 0.5,
                     channels: Optional[List[int]] = None,
                     callback: Optional[Callable] = None) -> bool:
        """
        Start channel hopping
        
        Args:
            mode: Hopping mode
            dwell_time: Time to stay on each channel
            channels: Custom channel list (None = default 2.4GHz)
            callback: Callback for channel changes
            
        Returns:
            True if hopping started
        """
        if self.is_hopping:
            return False
        
        self.is_hopping = True
        self._stop_event.clear()
        self.hops = 0
        self.hop_start_time = datetime.now()
        
        if callback:
            self._callbacks.append(callback)
        
        # Determine channel list
        if channels:
            self._channel_list = channels
        elif mode == HopMode.ALL_CHANNELS:
            self._channel_list = list(self.CHANNELS_24.keys()) + list(self.CHANNELS_5.keys())
        else:
            self._channel_list = list(self.CHANNELS_24.keys())
        
        self._hop_mode = mode
        self._dwell_time = dwell_time
        self._channel_index = 0
        
        self._hop_thread = threading.Thread(
            target=self._hop_loop,
            args=(mode, dwell_time)
        )
        self._hop_thread.start()
        
        self.logger.info(f"Started channel hopping (mode: {mode.value})")
        return True
    
    def _hop_loop(self, mode: HopMode, dwell_time: float):
        """Main hopping loop"""
        try:
            while not self._stop_event.is_set():
                # Determine next channel based on mode
                if mode == HopMode.TARGET_TRACKING and self.target_channel:
                    next_channel = self.target_channel
                elif mode == HopMode.RANDOM:
                    import random
                    next_channel = random.choice(self._channel_list)
                elif mode == HopMode.SEQUENTIAL:
                    next_channel = self._channel_list[self._channel_index % len(self._channel_list)]
                    self._channel_index += 1
                else:  # ALL_CHANNELS
                    next_channel = self._channel_list[self._channel_index % len(self._channel_list)]
                    self._channel_index += 1
                
                # Set channel
                self._set_channel(next_channel)
                self.hops += 1
                
                # Notify callbacks
                self._notify_callbacks('channel_changed', {
                    'channel': next_channel,
                    'frequency': self.current_frequency,
                    'hops': self.hops
                })
                
                # Wait (dwell time) or until stop
                self._stop_event.wait(dwell_time)
            
        except Exception as e:
            self.logger.error(f"Channel hopping error: {e}")
        finally:
            self.is_hopping = False
    
    def _set_channel(self, channel: int) -> bool:
        """
        Set Wi-Fi interface to specific channel
        
        Args:
            channel: Channel number
            
        Returns:
            True if successful
        """
        try:
            import subprocess
            
            # First, put interface in monitor mode if not already
            self._ensure_monitor_mode()
            
            # Set channel using iw
            if channel in self.CHANNELS_24:
                freq = self.CHANNELS_24[channel]
                cmd = f"iw dev {self.interface} set channel {channel}"
            elif channel in self.CHANNELS_5:
                freq = self.CHANNELS_5[channel]
                cmd = f"iw dev {self.interface} set channel {channel}"
            else:
                self.logger.warning(f"Unknown channel: {channel}")
                return False
            
            result = subprocess.run(
                cmd.split(),
                capture_output=True,
                text=True
            )
            
            if result.returncode == 0:
                self.current_channel = channel
                self.current_frequency = freq
                return True
            else:
                self.logger.error(f"Failed to set channel {channel}: {result.stderr}")
                return False
                
        except Exception as e:
            self.logger.error(f"Error setting channel: {e}")
            return False
    
    def _ensure_monitor_mode(self):
        """Ensure interface is in monitor mode"""
        try:
            import subprocess
            
            # Check current mode
            result = subprocess.run(
                f"iw {self.interface} info".split(),
                capture_output=True,
                text=True
            )
            
            if "monitor" not in result.stdout.lower():
                # Try to set monitor mode
                subprocess.run(f"iw {self.interface} set monitor control".split())
                
        except Exception:
            pass
    
    def track_target(self, bssid: str) -> bool:
        """
        Start tracking a specific target's channel
        
        Args:
            bssid: Target BSSID
            
        Returns:
            True if tracking started
        """
        self.target_bssid = bssid
        
        # Find target's channel
        self.logger.info(f"Starting target tracking: {bssid}")
        
        # Scan all channels to find target
        for channel in self.CHANNELS_24.keys():
            if self._stop_event.is_set():
                return False
            
            self._set_channel(channel)
            
            # Quick scan for target
            if self._find_target_on_channel(bssid):
                self.target_channel = channel
                self.logger.info(f"Found target {bssid} on channel {channel}")
                return True
        
        self.logger.warning(f"Target {bssid} not found")
        return False
    
    def _find_target_on_channel(self, bssid: str, timeout: float = 1.0) -> bool:
        """Check if target is on current channel"""
        found = False
        
        def packet_handler(pkt):
            nonlocal found
            if pkt.haslayer(Dot11Beacon):
                if pkt[Dot11].addr2 == bssid:
                    found = True
        
        try:
            sniff(
                iface=self.interface,
                prn=packet_handler,
                timeout=timeout,
                store=0
            )
        except Exception:
            pass
        
        return found
    
    def stop_hopping(self):
        """Stop channel hopping"""
        self._stop_event.set()
        self.is_hopping = False
        if self._hop_thread:
            self._hop_thread.join(timeout=5)
        self.logger.info("Stopped channel hopping")
    
    def add_callback(self, callback: Callable):
        """Add callback for hop events"""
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
    
    def get_channel_info(self, channel: int) -> Optional[ChannelInfo]:
        """
        Get information about a channel
        
        Args:
            channel: Channel number
            
        Returns:
            ChannelInfo or None
        """
        if channel in self.CHANNELS_24:
            return ChannelInfo(
                channel=channel,
                frequency=self.CHANNELS_24[channel],
                band="2.4GHz",
                is_dfs=False
            )
        elif channel in self.CHANNELS_5:
            return ChannelInfo(
                channel=channel,
                frequency=self.CHANNELS_5[channel],
                band="5GHz",
                is_dfs=channel in self.DFS_CHANNELS
            )
        return None
    
    def get_statistics(self) -> dict:
        """Get hopping statistics"""
        return {
            "is_hopping": self.is_hopping,
            "current_channel": self.current_channel,
            "current_frequency": self.current_frequency,
            "total_hops": self.hops,
            "target_bssid": self.target_bssid,
            "target_channel": self.target_channel,
            "networks_found": len(self.networks_found),
            "duration": (datetime.now() - self.hop_start_time).total_seconds() 
                       if self.hop_start_time else 0,
        }
    
    def get_supported_channels(self, band: str = "all") -> List[int]:
        """
        Get list of supported channels
        
        Args:
            band: "2.4", "5", or "all"
            
        Returns:
            List of channel numbers
        """
        if band == "2.4":
            return list(self.CHANNELS_24.keys())
        elif band == "5":
            return list(self.CHANNELS_5.keys())
        else:
            return list(self.CHANNELS_24.keys()) + list(self.CHANNELS_5.keys())
    
    def export_results(self, format: str = 'json') -> str:
        """Export hopping results"""
        import json
        
        return json.dumps({
            "statistics": self.get_statistics(),
            "networks_found": self.networks_found,
        }, indent=2)