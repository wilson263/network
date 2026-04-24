"""
NetworkSentinel - Beacon Flood Simulator
Floods the air with fake SSIDs to test device handling of network congestion
"""

import threading
import time
import random
import string
from typing import Dict, List, Optional, Callable
from dataclasses import dataclass, field
from datetime import datetime

from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, Dot11Elt, 
    sendp, conf
)

from ..core.logger import get_logger


@dataclass
class FakeNetwork:
    """Represents a fake network in the beacon flood"""
    ssid: str
    bssid: str
    channel: int
    security: str
    signal_strength: int


class BeaconFlood:
    """
    Beacon Flood Simulator
    Creates multiple fake Wi-Fi networks to test device behavior under congestion
    
    WARNING: Use only in controlled lab environments
    """
    
    # Pre-made SSID lists for different scenarios
    SSID_LISTS = {
        "funny": [
            "FBI Surveillance Van", "Pretty Fly for a Wi-Fi",
            "Tell My Wi-Fi Love Her", "Martin Router King",
            "The LAN Before Time", "Wi-Fight the Feeling",
            "Abraham Linksys", "Bill Wi the Science Fi",
            "Wu-Tang LAN", "Connecto Patronum",
            "LAN Solo", "The Empire Strik Back",
            "Obi LAN Kenobi", "Wi Fin-tastic",
            "No More Mister Wi-Fi", "Silence of the LANs",
        ],
        "scary": [
            "Virus Distribution Center", "Malware Download Zone",
            "Ransomware Server", "Trojan Horse WiFi",
            "Phishing Network", "DDoS Command Center",
            "Botnet Recruitment", "Crypto Miner v2.0",
            "Data Exfiltration Point", "Zero-Day Exploit Hub",
        ],
        "tech": [
            "5G Test Network", "6G Research Lab",
            "Quantum WiFi", "Neural Network Node",
            "AI Access Point", "Blockchain Router",
            "IoT Gateway", "Edge Computing Node",
            "SDN Controller", "NFV Infrastructure",
        ],
        "random": None,  # Generated dynamically
    }
    
    # Security types to simulate
    SECURITY_TYPES = ["Open", "WPA2", "WPA3", "WEP"]
    
    def __init__(self, interface: Optional[str] = None):
        """
        Initialize beacon flood simulator
        
        Args:
            interface: Wi-Fi interface to use
        """
        self.interface = interface
        self.logger = get_logger()
        self.is_flooding: bool = False
        self._stop_event = threading.Event()
        self._flood_thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable] = []
        
        # Flood configuration
        self.fake_networks: List[FakeNetwork] = []
        self.networks_created: int = 0
        self.packets_sent: int = 0
        self.flood_start_time: Optional[datetime] = None
        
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
    
    def start_flood(self, count: int = 50, ssid_list: str = "random",
                   interval: float = 0.1, randomize_signals: bool = True,
                   duration: int = 0) -> bool:
        """
        Start beacon flood
        
        Args:
            count: Number of fake networks to create
            ssid_list: SSID list to use (funny, scary, tech, random)
            interval: Interval between beacon transmissions
            randomize_signals: Randomize signal strength
            duration: Flood duration in seconds (0 = infinite)
            
        Returns:
            True if flood started
        """
        if self.is_flooding:
            return False
        
        self.is_flooding = True
        self._stop_event.clear()
        self.networks_created = 0
        self.packets_sent = 0
        self.flood_start_time = datetime.now()
        
        # Generate fake networks
        self.fake_networks = self._generate_networks(count, ssid_list, randomize_signals)
        
        self._flood_thread = threading.Thread(
            target=self._flood_loop,
            args=(interval, duration)
        )
        self._flood_thread.start()
        
        self.logger.info(f"Starting beacon flood with {count} fake networks")
        return True
    
    def _generate_networks(self, count: int, ssid_list: str,
                          randomize_signals: bool) -> List[FakeNetwork]:
        """Generate fake network configurations"""
        networks = []
        
        # Get SSID list
        if ssid_list == "random":
            ssids = [self._generate_random_ssid() for _ in range(count)]
        elif ssid_list in self.SSID_LISTS:
            base_ssids = self.SSID_LISTS[ssid_list]
            ssids = base_ssids * (count // len(base_ssids) + 1)
            ssids = ssids[:count]
        else:
            ssids = [self._generate_random_ssid() for _ in range(count)]
        
        for i in range(count):
            network = FakeNetwork(
                ssid=ssids[i] if i < len(ssids) else self._generate_random_ssid(),
                bssid=self._generate_bssid(),
                channel=random.choice([1, 6, 11]),
                security=random.choice(self.SECURITY_TYPES),
                signal_strength=random.randint(-90, -30) if randomize_signals else -50
            )
            networks.append(network)
            self.networks_created += 1
        
        return networks
    
    def _generate_random_ssid(self) -> str:
        """Generate a random SSID"""
        prefix = random.choice(["Network_", "WiFi_", "AP_", "WLAN_", "Hotspot_"])
        suffix = ''.join(random.choices(string.ascii_uppercase + string.digits, k=4))
        return f"{prefix}{suffix}"
    
    def _generate_bssid(self) -> str:
        """Generate a random BSSID (MAC address)"""
        # Use locally administered MAC addresses
        bssid = [0x02]  # Locally administered bit
        bssid.extend([random.randint(0x00, 0xff) for _ in range(5)])
        return ":".join(f"{b:02x}" for b in bssid)
    
    def _flood_loop(self, interval: float, duration: int):
        """Main flood loop"""
        try:
            start_time = time.time()
            beacon_index = 0
            
            while not self._stop_event.is_set():
                # Check duration
                if duration > 0 and (time.time() - start_time) > duration:
                    break
                
                # Send beacon for current network
                if self.fake_networks:
                    network = self.fake_networks[beacon_index % len(self.fake_networks)]
                    self._send_beacon(network)
                    beacon_index += 1
                
                time.sleep(interval)
            
            elapsed = time.time() - start_time
            self.logger.info(f"Beacon flood completed: {self.packets_sent} packets in {elapsed:.2f}s")
            
        except Exception as e:
            self.logger.error(f"Beacon flood error: {e}")
        finally:
            self.is_flooding = False
    
    def _send_beacon(self, network: FakeNetwork):
        """Send a beacon frame for a fake network"""
        try:
            # Build beacon frame
            dot11 = Dot11(
                type=0, subtype=8,
                addr1="ff:ff:ff:ff:ff:ff",
                addr2=network.bssid,
                addr3=network.bssid
            )
            
            # Beacon frame parameters
            beacon = Dot11Beacon(
                timestamp=int(time.time() * 1000000),
                beacon_interval=0x0064,
                cap=0x0411
            )
            
            # SSID element
            ssid_elt = Dot11Elt(ID="SSID", info=network.ssid.encode())
            
            # Supported rates
            rates_elt = Dot11Elt(ID="Rates", info=b'\x82\x84\x8b\x96\x0c\x12\x18\x24')
            
            # DS Parameter Set (channel)
            ds_elt = Dot11Elt(ID="DSset", info=bytes([network.channel]))
            
            # Build packet
            packet = RadioTap()/dot11/beacon/ssid_elt/rates_elt/ds_elt
            
            # Add security info
            if network.security != "Open":
                if network.security == "WEP":
                    # Set privacy bit
                    dot11.FCfield = 0x10
                elif network.security in ["WPA2", "WPA3"]:
                    # Add RSN element
                    rsn_info = self._build_rsn_info(network.security)
                    rsn_elt = Dot11Elt(ID="RSN", info=rsn_info)
                    packet = packet/rsn_elt
            
            sendp(packet, iface=self.interface, verbose=False, count=1)
            self.packets_sent += 1
            
            # Notify callbacks
            self._notify_callbacks('beacon_sent', network)
            
        except Exception as e:
            self.logger.debug(f"Error sending beacon: {e}")
    
    def _build_rsn_info(self, security: str) -> bytes:
        """Build RSN information element"""
        if security == "WPA3":
            # WPA3 RSN (simplified)
            return (
                b'\x01\x00' +  # Version
                b'\x00\x0f\xac\x08' +  # Group cipher (GCMP-256)
                b'\x01\x00' +  # Number of pairwise ciphers
                b'\x00\x0f\xac\x08' +  # Pairwise cipher (GCMP-256)
                b'\x01\x00' +  # Number of AKM suites
                b'\x00\x0f\xac\x08'   # AKM suite (SAE)
            )
        else:
            # WPA2 RSN
            return (
                b'\x01\x00' +  # Version
                b'\x00\x0f\xac\x04' +  # Group cipher (CCMP)
                b'\x01\x00' +  # Number of pairwise ciphers
                b'\x00\x0f\xac\x04' +  # Pairwise cipher (CCMP)
                b'\x01\x00' +  # Number of AKM suites
                b'\x00\x0f\xac\x02'   # AKM suite (PSK)
            )
    
    def stop_flood(self):
        """Stop beacon flood"""
        self._stop_event.set()
        self.is_flooding = False
        if self._flood_thread:
            self._flood_thread.join(timeout=5)
        self.logger.info("Stopped beacon flood")
    
    def add_custom_network(self, ssid: str, security: str = "Open",
                          channel: int = 6) -> FakeNetwork:
        """
        Add a custom fake network
        
        Args:
            ssid: Network SSID
            security: Security type
            channel: Wi-Fi channel
            
        Returns:
            Created fake network
        """
        network = FakeNetwork(
            ssid=ssid,
            bssid=self._generate_bssid(),
            channel=channel,
            security=security,
            signal_strength=-50
        )
        self.fake_networks.append(network)
        self.networks_created += 1
        return network
    
    def add_callback(self, callback: Callable):
        """Add callback for flood events"""
        self._callbacks.append(callback)
    
    def remove_callback(self, callback: Callable):
        """Remove callback"""
        if callback in self._callbacks:
            self._callbacks.remove(callback)
    
    def _notify_callbacks(self, event: str, data):
        """Notify callbacks"""
        for callback in self._callbacks:
            try:
                callback(event, data)
            except Exception as e:
                self.logger.error(f"Callback error: {e}")
    
    def get_statistics(self) -> dict:
        """Get flood statistics"""
        security_counts = {}
        for net in self.fake_networks:
            security_counts[net.security] = security_counts.get(net.security, 0) + 1
        
        return {
            "is_flooding": self.is_flooding,
            "networks_created": self.networks_created,
            "packets_sent": self.packets_sent,
            "security_distribution": security_counts,
            "duration": (datetime.now() - self.flood_start_time).total_seconds() 
                       if self.flood_start_time else 0,
        }
    
    def get_network_list(self) -> List[Dict]:
        """Get list of fake networks"""
        return [
            {
                "ssid": n.ssid,
                "bssid": n.bssid,
                "channel": n.channel,
                "security": n.security,
            }
            for n in self.fake_networks
        ]
    
    def export_results(self, format: str = 'json') -> str:
        """Export flood results"""
        import json
        import csv
        import io
        
        if format == 'json':
            return json.dumps({
                "statistics": self.get_statistics(),
                "networks": self.get_network_list(),
            }, indent=2)
        
        elif format == 'csv':
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(['SSID', 'BSSID', 'Channel', 'Security'])
            for n in self.fake_networks:
                writer.writerow([n.ssid, n.bssid, n.channel, n.security])
            return output.getvalue()
        
        else:  # text
            lines = []
            lines.append("Beacon Flood Results")
            lines.append("=" * 60)
            lines.append(f"Networks Created: {self.networks_created}")
            lines.append(f"Packets Sent: {self.packets_sent}")
            lines.append("")
            lines.append(f"{'SSID':25} {'BSSID':17} {'Ch':3} {'Security'}")
            lines.append("-" * 60)
            for n in self.fake_networks[:50]:  # Limit output
                lines.append(f"{n.ssid:25} {n.bssid:17} {n.channel:3} {n.security}")
            return '\n'.join(lines)