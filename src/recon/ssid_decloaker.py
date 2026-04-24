"""
NetworkSentinel - SSID Decloaker
Identifies hidden Wi-Fi networks that aren't broadcasting their SSIDs
"""

import threading
import time
import re
import subprocess
from typing import Dict, List, Optional, Callable, Set
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from collections import defaultdict

from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp,
    Dot11Auth, Dot11AssoReq, Dot11AssoResp, Dot11Deauth,
    sniff, sendp, conf
)

from ..core.logger import get_logger


@dataclass
class WiFiNetwork:
    """Represents a discovered Wi-Fi network"""
    bssid: str  # MAC address of access point
    ssid: Optional[str] = None
    channel: int = 0
    rssi: int = 0
    security: str = ""  # WPA2, WPA3, WEP, Open
    is_hidden: bool = False
    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)
    client_count: int = 0
    signal_history: List[int] = field(default_factory=list)
    revealed_ssid: Optional[str] = None  # SSID revealed through probing
    revealed_method: Optional[str] = None  # How the SSID was revealed


class SSIDDecloaker:
    """
    Hidden Wi-Fi network detector
    Identifies networks with hidden SSIDs and attempts to reveal them
    """
    
    def __init__(self, interface: Optional[str] = None):
        """
        Initialize SSID decloaker
        
        Args:
            interface: Wi-Fi interface to use
        """
        self.interface = interface
        self.logger = get_logger()
        self.networks: Dict[str, WiFiNetwork] = {}
        self.hidden_networks: Dict[str, WiFiNetwork] = {}
        self.is_scanning: bool = False
        self._stop_event = threading.Event()
        self._scan_thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable] = []
        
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
    
    def start_scan(self, duration: int = 60,
                   callback: Optional[Callable] = None) -> bool:
        """
        Start scanning for hidden networks
        
        Args:
            duration: Scan duration in seconds
            callback: Callback for discovered networks
            
        Returns:
            True if scan started
        """
        if self.is_scanning:
            return False
        
        self.is_scanning = True
        self._stop_event.clear()
        
        if callback:
            self._callbacks.append(callback)
        
        self._scan_thread = threading.Thread(target=self._scan_loop, args=(duration,))
        self._scan_thread.start()
        
        self.logger.info(f"Started SSID decloaker scanning (duration: {duration}s)")
        return True
    
    def _scan_loop(self, duration: int):
        """Main scan loop"""
        try:
            start_time = time.time()
            
            def packet_handler(pkt):
                self._process_packet(pkt)
                
                # Check duration
                if duration > 0 and (time.time() - start_time) > duration:
                    self._stop_event.set()
            
            # Sniff for management frames
            sniff(
                iface=self.interface,
                prn=packet_handler,
                store=0,
                stop_filter=lambda x: self._stop_event.is_set()
            )
            
        except Exception as e:
            self.logger.error(f"SSID decloaker scan error: {e}")
        finally:
            self.is_scanning = False
    
    def _process_packet(self, pkt):
        """
        Process captured Wi-Fi packet
        
        Args:
            pkt: Scapy packet
        """
        if not pkt.haslayer(Dot11):
            return
        
        # Check for beacon frames with hidden SSID
        if pkt.haslayer(Dot11Beacon):
            self._process_beacon(pkt)
        
        # Check for probe requests (can reveal hidden SSIDs)
        elif pkt.haslayer(Dot11ProbeReq):
            self._process_probe_request(pkt)
        
        # Check for probe responses
        elif pkt.haslayer(Dot11ProbeResp):
            self._process_probe_response(pkt)
        
        # Check for association requests (reveal SSID)
        elif pkt.haslayer(Dot11AssoReq):
            self._process_assoc_request(pkt)
    
    def _process_beacon(self, pkt):
        """Process beacon frame"""
        try:
            bssid = pkt[Dot11].addr2
            ssid_info = pkt[Dot11Elt].info
            
            # Check if SSID is hidden (empty or null)
            is_hidden = not ssid_info or len(ssid_info) == 0
            
            # Extract channel from DS Parameter Set
            channel = self._extract_channel(pkt)
            
            # Extract signal strength
            rssi = self._extract_rssi(pkt)
            
            # Extract security info
            security = self._extract_security(pkt)
            
            if bssid not in self.networks:
                network = WiFiNetwork(
                    bssid=bssid,
                    ssid=ssid_info.decode('utf-8', errors='ignore') if ssid_info else None,
                    channel=channel,
                    rssi=rssi,
                    security=security,
                    is_hidden=is_hidden
                )
                self.networks[bssid] = network
                
                if is_hidden:
                    self.hidden_networks[bssid] = network
                    self.logger.info(f"Hidden network detected: {bssid} (Channel: {channel})")
            else:
                network = self.networks[bssid]
                network.last_seen = datetime.now()
                network.rssi = rssi
                network.channel = channel
                network.signal_history.append(rssi)
                
                # Keep only last 20 readings
                if len(network.signal_history) > 20:
                    network.signal_history = network.signal_history[-20:]
            
            # Notify callbacks
            self._notify_callbacks('network_detected', network)
            
        except Exception as e:
            self.logger.debug(f"Error processing beacon: {e}")
    
    def _process_probe_request(self, pkt):
        """
        Process probe request frame
        These can reveal hidden SSIDs when clients search for networks
        """
        try:
            client_mac = pkt[Dot11].addr2
            ssid_info = pkt[Dot11Elt].info
            
            if not ssid_info:
                return
            
            ssid = ssid_info.decode('utf-8', errors='ignore')
            
            # This is a client looking for a network
            # Store for analysis
            if ssid and ssid != "":
                self.logger.debug(f"Client {client_mac} probing for: {ssid}")
                
        except Exception as e:
            self.logger.debug(f"Error processing probe request: {e}")
    
    def _process_probe_response(self, pkt):
        """
        Process probe response frame
        These often contain the SSID even for hidden networks
        """
        try:
            bssid = pkt[Dot11].addr2
            ssid_info = pkt[Dot11Elt].info
            
            if not ssid_info:
                return
            
            ssid = ssid_info.decode('utf-8', errors='ignore')
            
            if bssid in self.hidden_networks:
                # We found the SSID for a hidden network!
                network = self.hidden_networks[bssid]
                if not network.revealed_ssid:
                    network.revealed_ssid = ssid
                    network.revealed_method = "Probe Response"
                    network.ssid = ssid
                    network.is_hidden = False
                    
                    self.logger.info(f"Hidden SSID REVEALED: {ssid} ({bssid}) via Probe Response")
                    
                    # Move from hidden to regular networks
                    del self.hidden_networks[bssid]
                    
                    self._notify_callbacks('ssid_revealed', network)
            
        except Exception as e:
            self.logger.debug(f"Error processing probe response: {e}")
    
    def _process_assoc_request(self, pkt):
        """
        Process association request frame
        These always contain the SSID
        """
        try:
            bssid = pkt[Dot11].addr3
            ssid_info = pkt[Dot11Elt].info
            
            if not ssid_info:
                return
            
            ssid = ssid_info.decode('utf-8', errors='ignore')
            
            if bssid in self.hidden_networks:
                network = self.hidden_networks[bssid]
                if not network.revealed_ssid:
                    network.revealed_ssid = ssid
                    network.revealed_method = "Association Request"
                    network.ssid = ssid
                    network.is_hidden = False
                    
                    self.logger.info(f"Hidden SSID REVEALED: {ssid} ({bssid}) via Assoc Request")
                    
                    # Move from hidden to regular networks
                    del self.hidden_networks[bssid]
                    
                    self._notify_callbacks('ssid_revealed', network)
            
        except Exception as e:
            self.logger.debug(f"Error processing assoc request: {e}")
    
    def _extract_channel(self, pkt) -> int:
        """Extract channel from packet"""
        try:
            # Look for DS Parameter Set (ID=3)
            elt = pkt.getlayer(Dot11Elt, ID=3)
            if elt and len(elt.info) >= 1:
                return int(elt.info[0])
        except Exception:
            pass
        return 0
    
    def _extract_rssi(self, pkt) -> int:
        """Extract signal strength from packet"""
        try:
            # Scapy provides signal strength in notacked or dBm_AntSignal
            if hasattr(pkt, 'dBm_AntSignal') and pkt.dBm_AntSignal:
                return pkt.dBm_AntSignal
            elif hasattr(pkt, 'notacked'):
                return pkt.notacked
        except Exception:
            pass
        return 0
    
    def _extract_security(self, pkt) -> str:
        """Extract security type from beacon"""
        security = "Open"
        try:
            # Check for RSN (WPA2/WPA3)
            rsn = pkt.getlayer(Dot11Elt, ID=48)
            if rsn:
                rsn_info = rsn.info
                if len(rsn_info) >= 2:
                    # Check for WPA3 (AKM suite selector 00-0F-AC:8)
                    if b'\x00\x0f\xac\x08' in rsn_info:
                        security = "WPA3"
                    else:
                        security = "WPA2"
            
            # Check for WPA
            wpa = pkt.getlayer(Dot11Elt, ID=221)
            if wpa and not rsn:
                if b'\x00P\xf2\x01' in wpa.info:
                    security = "WPA"
            
            # Check for WEP (privacy bit)
            if pkt[Dot11].FCfield & 0x10:  # Privacy bit set
                if security == "Open":
                    security = "WEP"
                    
        except Exception:
            pass
        
        return security
    
    def active_probe(self, bssid: str) -> bool:
        """
        Actively probe a hidden network to reveal its SSID
        
        Args:
            bssid: Target BSSID
            
        Returns:
            True if probe sent successfully
        """
        try:
            # Send a probe request to the hidden network
            probe_req = RadioTap()/Dot11(type=0, subtype=4, 
                                         addr1=bssid, 
                                         addr2="ff:ff:ff:ff:ff:ff",
                                         addr3=bssid)/Dot11ProbeReq()
            
            sendp(probe_req, iface=self.interface, count=3, verbose=False)
            self.logger.info(f"Sent active probe to {bssid}")
            return True
            
        except Exception as e:
            self.logger.error(f"Active probe failed: {e}")
            return False
    
    def stop_scan(self):
        """Stop scanning"""
        self._stop_event.set()
        self.is_scanning = False
        if self._scan_thread:
            self._scan_thread.join(timeout=5)
        self.logger.info("Stopped SSID decloaker scanning")
    
    def get_hidden_networks(self) -> List[WiFiNetwork]:
        """Get list of hidden networks"""
        return list(self.hidden_networks.values())
    
    def get_revealed_networks(self) -> List[WiFiNetwork]:
        """Get networks where SSID was revealed"""
        return [n for n in self.networks.values() if n.revealed_ssid]
    
    def add_callback(self, callback: Callable):
        """Add callback for network discovery"""
        self._callbacks.append(callback)
    
    def remove_callback(self, callback: Callable):
        """Remove callback"""
        if callback in self._callbacks:
            self._callbacks.remove(callback)
    
    def _notify_callbacks(self, event: str, network: WiFiNetwork):
        """Notify all callbacks"""
        for callback in self._callbacks:
            try:
                callback(event, network)
            except Exception as e:
                self.logger.error(f"Callback error: {e}")
    
    def get_statistics(self) -> dict:
        """Get scan statistics"""
        security_types = defaultdict(int)
        channels = defaultdict(int)
        
        for network in self.networks.values():
            security_types[network.security] += 1
            if network.channel > 0:
                channels[network.channel] += 1
        
        return {
            "total_networks": len(self.networks),
            "hidden_networks": len(self.hidden_networks),
            "revealed_networks": len(self.get_revealed_networks()),
            "security_types": dict(security_types),
            "channels": dict(channels),
            "is_scanning": self.is_scanning,
        }
    
    def export_networks(self, format: str = 'json') -> str:
        """
        Export discovered networks
        
        Args:
            format: Export format
            
        Returns:
            Formatted string
        """
        import json
        import csv
        import io
        
        if format == 'json':
            return json.dumps([
                {
                    'bssid': n.bssid,
                    'ssid': n.ssid,
                    'channel': n.channel,
                    'rssi': n.rssi,
                    'security': n.security,
                    'is_hidden': n.is_hidden,
                    'revealed_ssid': n.revealed_ssid,
                    'revealed_method': n.revealed_method,
                }
                for n in self.networks.values()
            ], indent=2)
        
        elif format == 'csv':
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(['BSSID', 'SSID', 'Channel', 'RSSI', 'Security', 
                           'Hidden', 'Revealed SSID', 'Method'])
            for n in self.networks.values():
                writer.writerow([n.bssid, n.ssid, n.channel, n.rssi,
                               n.security, n.is_hidden, n.revealed_ssid,
                               n.revealed_method])
            return output.getvalue()
        
        else:  # text
            lines = []
            lines.append(f"{'BSSID':17} {'SSID':25} {'Ch':3} {'RSSI':5} {'Security':8} {'Status'}")
            lines.append("-" * 80)
            for n in sorted(self.networks.values(), key=lambda x: x.rssi, reverse=True):
                status = "HIDDEN" if n.is_hidden else (f"Revealed: {n.revealed_ssid}" if n.revealed_ssid else "Visible")
                lines.append(f"{n.bssid:17} {n.ssid or 'N/A':25} {n.channel:3} {n.rssi:5} {n.security:8} {status}")
            return '\n'.join(lines)