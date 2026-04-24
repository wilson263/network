"""
NetworkSentinel - Core Network Engine
Main networking engine using Scapy for packet manipulation
"""

import socket
import struct
import threading
import queue
import time
from typing import Dict, List, Optional, Callable, Any
from dataclasses import dataclass, field
from datetime import datetime
from collections import defaultdict

from scapy.all import (
    ARP, Ether, IP, UDP, TCP, ICMP, DNS, DNSQR,
    sendp, send, sr1, srp, sniff, get_if_addr, get_if_hwaddr,
    getmacbyip, conf, wrpcap, rdpcap
)
import numpy as np


@dataclass
class NetworkDevice:
    """Represents a discovered network device"""
    ip: str
    mac: str
    vendor: Optional[str] = None
    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)
    is_active: bool = True
    open_ports: List[int] = field(default_factory=list)
    os_guess: Optional[str] = None


@dataclass
class PacketStats:
    """Statistics for packet analysis"""
    total_packets: int = 0
    bytes_transferred: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    icmp_packets: int = 0
    dns_queries: int = 0
    avg_packet_size: float = 0.0
    packets_per_second: float = 0.0


class NetworkEngine:
    """
    Core networking engine for NetworkSentinel
    Handles all low-level network operations using Scapy
    """
    
    def __init__(self, interface: Optional[str] = None):
        """
        Initialize the network engine
        
        Args:
            interface: Network interface to use (None for default)
        """
        self.interface = interface
        self.gateway_ip: Optional[str] = None
        self.local_ip: Optional[str] = None
        self.local_mac: Optional[str] = None
        self.discovered_devices: Dict[str, NetworkDevice] = {}
        self.packet_queue: queue.Queue = queue.Queue()
        self.sniffing_active: bool = False
        self.sniffer_thread: Optional[threading.Thread] = None
        self.callbacks: Dict[str, List[Callable]] = defaultdict(list)
        self.stats = PacketStats()
        self._stop_event = threading.Event()
        
        # Initialize interface info
        self._init_interface()
    
    def _init_interface(self):
        """Initialize network interface information"""
        try:
            if self.interface:
                conf.iface = self.interface
                self.local_ip = get_if_addr(self.interface)
                self.local_mac = get_if_hwaddr(self.interface)
            else:
                self.local_ip = get_if_addr(conf.iface)
                self.local_mac = get_if_hwaddr(conf.iface)
                self.interface = conf.iface
            
            # Try to get gateway IP
            self.gateway_ip = self._get_gateway_ip()
            
        except Exception as e:
            print(f"[Engine] Error initializing interface: {e}")
    
    def _get_gateway_ip(self) -> Optional[str]:
        """Get the default gateway IP address"""
        try:
            # Create a socket to determine gateway
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            # Return network with .1 as gateway (common default)
            parts = ip.rsplit('.', 1)
            return f"{parts[0]}.1"
        except Exception:
            return None
    
    def arp_scan(self, target_range: Optional[str] = None, 
                 timeout: int = 2, callback: Optional[Callable] = None) -> Dict[str, NetworkDevice]:
        """
        Perform ARP scan to discover devices on the network
        
        Args:
            target_range: IP range to scan (e.g., "192.168.1.0/24")
            timeout: Timeout in seconds for ARP replies
            callback: Optional callback for each discovered device
            
        Returns:
            Dictionary of discovered devices keyed by IP
        """
        if not target_range:
            # Auto-detect network range
            if self.local_ip:
                parts = self.local_ip.rsplit('.', 1)
                target_range = f"{parts[0]}.0/24"
            else:
                raise ValueError("No target range specified and couldn't auto-detect")
        
        print(f"[Engine] Starting ARP scan on {target_range}")
        
        # Create ARP request
        arp_request = ARP(pdst=target_range)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = broadcast/arp_request
        
        # Send and receive
        answered, unanswered = srp(packet, timeout=timeout, verbose=False, 
                                   iface=self.interface)
        
        devices = {}
        for sent, received in answered:
            device = NetworkDevice(
                ip=received.psrc,
                mac=received.hwsrc,
                vendor=self._get_vendor(received.hwsrc)
            )
            devices[received.psrc] = device
            self.discovered_devices[received.psrc] = device
            
            if callback:
                callback(device)
        
        print(f"[Engine] ARP scan complete. Found {len(devices)} devices")
        return devices
    
    def _get_vendor(self, mac: str) -> Optional[str]:
        """Get vendor name from MAC address OUI"""
        # Common OUI mappings (simplified)
        oui_db = {
            "00:0C:29": "VMware",
            "08:00:27": "VirtualBox",
            "52:54:00": "QEMU",
            "00:1A:2B": "Apple",
            "B8:27:EB": "Raspberry Pi",
            "DC:A6:32": "Raspberry Pi",
            "E4:5F:01": "Samsung",
            "3C:5A:B4": "Google",
            "00:1E:C2": "Cisco",
            "00:50:56": "VMware",
        }
        
        oui = mac[:8].upper()
        return oui_db.get(oui, "Unknown")
    
    def port_scan(self, target_ip: str, ports: Optional[List[int]] = None,
                  timeout: int = 1) -> List[int]:
        """
        Perform TCP port scan on a target
        
        Args:
            target_ip: Target IP address
            ports: List of ports to scan (default: common ports)
            timeout: Timeout for each probe
            
        Returns:
            List of open ports
        """
        if not ports:
            ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 
                     993, 995, 1723, 3306, 3389, 5900, 8080, 8443]
        
        open_ports = []
        
        for port in ports:
            try:
                # Create TCP SYN packet
                ip = IP(dst=target_ip)
                tcp = TCP(dport=port, flags='S')
                packet = ip/tcp
                
                response = sr1(packet, timeout=timeout, verbose=False)
                
                if response and response.haslayer(TCP):
                    if response[TCP].flags == 0x12:  # SYN-ACK
                        open_ports.append(port)
                        # Send RST to close connection
                        send(IP(dst=target_ip)/TCP(dport=port, flags='R'), verbose=False)
                        
            except Exception:
                continue
        
        # Update device info if exists
        if target_ip in self.discovered_devices:
            self.discovered_devices[target_ip].open_ports = open_ports
        
        return open_ports
    
    def start_sniffer(self, packet_filter: str = "", count: int = 0,
                      callback: Optional[Callable] = None) -> bool:
        """
        Start packet sniffer in background thread
        
        Args:
            packet_filter: BPF filter string
            count: Number of packets to capture (0 = infinite)
            callback: Callback for each packet
            
        Returns:
            True if sniffer started successfully
        """
        if self.sniffing_active:
            return False
        
        self._stop_event.clear()
        self.sniffing_active = True
        
        def sniff_thread():
            sniff(
                iface=self.interface,
                filter=packet_filter,
                prn=self._packet_callback,
                store=0,
                stop_filter=lambda x: self._stop_event.is_set()
            )
        
        self.sniffer_thread = threading.Thread(target=sniff_thread, daemon=True)
        self.sniffer_thread.start()
        
        print(f"[Engine] Sniffer started on {self.interface}")
        return True
    
    def stop_sniffer(self):
        """Stop the packet sniffer"""
        self._stop_event.set()
        self.sniffing_active = False
        if self.sniffer_thread:
            self.sniffer_thread.join(timeout=5)
        print("[Engine] Sniffer stopped")
    
    def _packet_callback(self, packet):
        """Internal packet callback for processing captured packets"""
        self.stats.total_packets += 1
        self.stats.bytes_transferred += len(packet)
        
        # Update protocol stats
        if packet.haslayer(TCP):
            self.stats.tcp_packets += 1
        elif packet.haslayer(UDP):
            self.stats.udp_packets += 1
        elif packet.haslayer(ICMP):
            self.stats.icmp_packets += 1
        
        if packet.haslayer(DNS) and packet.haslayer(DNSQR):
            self.stats.dns_queries += 1
        
        # Calculate average packet size
        if self.stats.total_packets > 0:
            self.stats.avg_packet_size = self.stats.bytes_transferred / self.stats.total_packets
        
        # Put packet in queue for processing
        self.packet_queue.put(packet)
        
        # Call registered callbacks
        for cb in self.callbacks.get('packet', []):
            try:
                cb(packet)
            except Exception as e:
                print(f"[Engine] Callback error: {e}")
    
    def send_arp_spoof(self, target_ip: str, gateway_ip: str, 
                       enable: bool = True) -> bool:
        """
        Send ARP spoof packets (for educational MitM simulation)
        
        Args:
            target_ip: Target IP to spoof
            gateway_ip: Gateway IP to impersonate
            enable: True to start spoofing, False to stop
            
        Returns:
            True if operation started/stopped successfully
        """
        if enable:
            # Send ARP reply to target claiming we are gateway
            arp_response = ARP(
                op=2,
                psrc=gateway_ip,
                pdst=target_ip,
                hwdst=self._get_mac(target_ip)
            )
            send(arp_response, count=1, verbose=False)
            return True
        else:
            # Send correct ARP to restore
            arp_correct = ARP(
                op=2,
                psrc=gateway_ip,
                pdst=target_ip,
                hwdst=getmacbyip(target_ip)
            )
            send(arp_correct, count=3, verbose=False)
            return True
    
    def _get_mac(self, ip: str) -> str:
        """Get MAC address for an IP"""
        if ip in self.discovered_devices:
            return self.discovered_devices[ip].mac
        return getmacbyip(ip) or "ff:ff:ff:ff:ff:ff"
    
    def send_deauth(self, target_mac: str, ap_mac: str, 
                    count: int = 10, interface: Optional[str] = None) -> int:
        """
        Send deauthentication frames (for security testing)
        
        Args:
            target_mac: Target client MAC address
            ap_mac: Access point MAC address
            count: Number of deauth frames to send
            interface: Interface to use (overrides default)
            
        Returns:
            Number of packets sent
        """
        if not interface:
            interface = self.interface
        
        # Create deauth packet
        dot11 = Ether(dst=target_mac, src=ap_mac)/Dot11(subtype=12, addr1=target_mac, 
                                                          addr2=ap_mac, addr3=ap_mac)
        packet = RadioTap()/dot11/Dot11Deauth(reason=7)
        
        sent = 0
        try:
            for _ in range(count):
                sendp(packet, iface=interface, verbose=False)
                sent += 1
                time.sleep(0.1)
        except Exception as e:
            print(f"[Engine] Deauth error: {e}")
        
        return sent
    
    def dns_spoof(self, target_ip: str, domain: str, 
                  spoofed_ip: str) -> bool:
        """
        Perform DNS spoofing (for educational purposes)
        
        Args:
            target_ip: Target IP address
            domain: Domain to spoof
            spoofed_ip: IP to redirect to
            
        Returns:
            True if spoof packet sent successfully
        """
        # Create DNS response
        dns_response = IP(dst=target_ip)/UDP(dport=53)/DNS(
            id=1,
            qr=1,  # Response
            aa=1,  # Authoritative
            qd=DNSQR(qname=domain),
            ans=DNSRR(rrname=domain, rdata=spoofed_ip)
        )
        
        send(dns_response, verbose=False)
        return True
    
    def get_stats(self) -> PacketStats:
        """Get current packet statistics"""
        return self.stats
    
    def reset_stats(self):
        """Reset packet statistics"""
        self.stats = PacketStats()
    
    def register_callback(self, event: str, callback: Callable):
        """Register a callback for an event"""
        self.callbacks[event].append(callback)
    
    def unregister_callback(self, event: str, callback: Callable):
        """Unregister a callback"""
        if callback in self.callbacks[event]:
            self.callbacks[event].remove(callback)
    
    def save_capture(self, filename: str):
        """Save captured packets to file"""
        packets = []
        while not self.packet_queue.empty():
            packets.append(self.packet_queue.get())
        wrpcap(filename, packets)
    
    def load_capture(self, filename: str) -> List:
        """Load packets from capture file"""
        return rdpcap(filename)
    
    def get_network_info(self) -> Dict[str, Any]:
        """Get current network information"""
        return {
            "interface": self.interface,
            "local_ip": self.local_ip,
            "local_mac": self.local_mac,
            "gateway_ip": self.gateway_ip,
            "devices_found": len(self.discovered_devices),
            "sniffing_active": self.sniffing_active,
            "stats": {
                "total_packets": self.stats.total_packets,
                "bytes_transferred": self.stats.bytes_transferred,
                "tcp_packets": self.stats.tcp_packets,
                "udp_packets": self.stats.udp_packets,
                "dns_queries": self.stats.dns_queries,
            }
        }


# Import Dot11 and RadioTap for Wi-Fi operations
try:
    from scapy.all import Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, \
        Dot11Auth, Dot11AssoReq, Dot11AssoResp, Dot11Deauth, RadioTap
except ImportError:
    pass