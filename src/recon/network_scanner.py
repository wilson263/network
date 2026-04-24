"""
NetworkSentinel - Multi-Target Network Scanner
ARP-based discovery of IP and MAC addresses on local network
"""

import threading
import queue
import time
from typing import Dict, List, Optional, Callable, Set
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from collections import defaultdict
import socket
import struct

from scapy.all import (
    ARP, Ether, IP, ICMP, TCP, UDP,
    srp, sr1, send, sniff, get_if_addr, get_if_hwaddr,
    conf, getmacbyip
)
import numpy as np

from ..core.logger import get_logger


@dataclass
class DiscoveredHost:
    """Represents a discovered network host"""
    ip: str
    mac: str
    vendor: Optional[str] = None
    hostname: Optional[str] = None
    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)
    is_online: bool = True
    response_times: List[float] = field(default_factory=list)
    os_fingerprint: Optional[str] = None
    open_ports: List[int] = field(default_factory=list)
    
    @property
    def avg_response_time(self) -> float:
        """Calculate average response time"""
        if not self.response_times:
            return 0.0
        return sum(self.response_times) / len(self.response_times)
    
    @property
    def is_local(self) -> bool:
        """Check if host is on local network"""
        return self.ip.startswith(('192.168.', '10.', '172.16.', '172.17.', 
                                   '172.18.', '172.19.', '172.20.', '172.21.',
                                   '172.22.', '172.23.', '172.24.', '172.25.',
                                   '172.26.', '172.27.', '172.28.', '172.29.',
                                   '172.30.', '172.31.'))


class NetworkScanner:
    """
    Multi-target network scanner using ARP, ICMP, and TCP probes
    for comprehensive host discovery
    """
    
    # Common OUI (Organizationally Unique Identifier) mappings
    OUI_DATABASE = {
        "00:0C:29": "VMware",
        "08:00:27": "VirtualBox",
        "52:54:00": "QEMU/KVM",
        "00:1A:2B": "Apple",
        "00:1B:63": "Apple",
        "00:1C:B3": "Apple",
        "00:1E:C2": "Cisco",
        "00:22:6B": "Cisco",
        "00:23:04": "Cisco",
        "B8:27:EB": "Raspberry Pi Foundation",
        "DC:A6:32": "Raspberry Pi Foundation",
        "D8:3A:DD": "Raspberry Pi Foundation",
        "E4:5F:01": "Samsung Electronics",
        "3C:5A:B4": "Google",
        "00:1A:11": "Sony",
        "00:D9:D1": "Sony",
        "00:50:56": "VMware",
        "00:05:69": "VMware",
        "00:15:5D": "Microsoft Hyper-V",
        "00:1DD8": "Microsoft Hyper-V",
        "0A:00:27": "VirtualBox",
        "08:60:6E": "ASUS",
        "14:AB:C5": "Intel",
        "28:C2:DD": "Intel",
        "34:17:EB": "Intel",
        "54:EE:75": "Intel",
        "68:17:29": "Intel",
        "70:F1:96": "Intel",
        "80:86:F2": "Intel",
        "9C:E6:E7": "Intel",
        "A8:60:B6": "Intel",
        "B4:2E:99": "Intel",
        "B8:08:CF": "Intel",
        "C8:D3:A3": "Intel",
        "DC:4A:3E": "Intel",
        "EC:42:F0": "Intel",
        "F0:4D:A2": "Intel",
        "F8:34:A4": "Intel",
    }
    
    def __init__(self, interface: Optional[str] = None):
        """
        Initialize network scanner
        
        Args:
            interface: Network interface to use
        """
        self.interface = interface
        self.logger = get_logger()
        self.hosts: Dict[str, DiscoveredHost] = {}
        self.scan_queue: queue.Queue = queue.Queue()
        self.is_scanning: bool = False
        self._stop_event = threading.Event()
        self._worker_threads: List[threading.Thread] = []
        self._callbacks: List[Callable] = []
        
        # Initialize interface
        self._init_interface()
    
    def _init_interface(self):
        """Initialize network interface"""
        try:
            if self.interface:
                conf.iface = self.interface
            else:
                self.interface = conf.iface
            
            self.local_ip = get_if_addr(self.interface)
            self.local_mac = get_if_hwaddr(self.interface)
            
            # Determine network range
            self._determine_network_range()
            
        except Exception as e:
            self.logger.error(f"Failed to initialize interface: {e}")
            raise
    
    def _determine_network_range(self):
        """Determine the local network range"""
        if self.local_ip:
            parts = self.local_ip.rsplit('.', 1)
            self.network_range = f"{parts[0]}.0/24"
            self.gateway_ip = f"{parts[0]}.1"
        else:
            self.network_range = "192.168.1.0/24"
            self.gateway_ip = "192.168.1.1"
    
    def _get_vendor(self, mac: str) -> str:
        """
        Get vendor name from MAC address
        
        Args:
            mac: MAC address string
            
        Returns:
            Vendor name or 'Unknown'
        """
        oui = mac[:8].upper()
        return self.OUI_DATABASE.get(oui, "Unknown")
    
    def _resolve_hostname(self, ip: str) -> Optional[str]:
        """
        Resolve hostname for an IP address
        
        Args:
            ip: IP address
            
        Returns:
            Hostname or None
        """
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname
        except (socket.herror, socket.gaierror):
            return None
    
    def arp_scan(self, target_range: Optional[str] = None, 
                 timeout: int = 2, parallel: bool = True) -> Dict[str, DiscoveredHost]:
        """
        Perform ARP scan to discover hosts
        
        Args:
            target_range: IP range to scan (e.g., "192.168.1.0/24")
            timeout: Timeout in seconds
            parallel: Use parallel scanning
            
        Returns:
            Dictionary of discovered hosts
        """
        if not target_range:
            target_range = self.network_range
        
        self.logger.info(f"Starting ARP scan on {target_range}")
        start_time = time.time()
        
        # Create ARP request packet
        arp_request = ARP(pdst=target_range)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = broadcast/arp_request
        
        # Send and receive
        try:
            answered, unanswered = srp(
                packet, 
                timeout=timeout, 
                verbose=False,
                iface=self.interface,
                retry=2
            )
            
            for sent, received in answered:
                ip = received.psrc
                mac = received.hwsrc
                
                if ip not in self.hosts:
                    host = DiscoveredHost(
                        ip=ip,
                        mac=mac,
                        vendor=self._get_vendor(mac),
                        hostname=self._resolve_hostname(ip)
                    )
                    self.hosts[ip] = host
                else:
                    self.hosts[ip].last_seen = datetime.now()
                    self.hosts[ip].mac = mac
                    self.hosts[ip].vendor = self._get_vendor(mac)
                
                # Notify callbacks
                for callback in self._callbacks:
                    try:
                        callback('host_discovered', self.hosts[ip])
                    except Exception as e:
                        self.logger.error(f"Callback error: {e}")
            
            elapsed = time.time() - start_time
            self.logger.info(f"ARP scan complete. Found {len(answered)} hosts in {elapsed:.2f}s")
            
        except Exception as e:
            self.logger.error(f"ARP scan failed: {e}")
        
        return self.hosts
    
    def icmp_scan(self, target_ips: List[str], 
                  timeout: int = 1) -> Dict[str, DiscoveredHost]:
        """
        Perform ICMP ping scan
        
        Args:
            target_ips: List of IP addresses to scan
            timeout: Timeout in seconds
            
        Returns:
            Dictionary of discovered hosts
        """
        self.logger.info(f"Starting ICMP scan on {len(target_ips)} hosts")
        
        for ip in target_ips:
            try:
                start_time = time.time()
                response = sr1(
                    IP(dst=ip)/ICMP(),
                    timeout=timeout,
                    verbose=False
                )
                response_time = (time.time() - start_time) * 1000  # ms
                
                if response:
                    if ip not in self.hosts:
                        host = DiscoveredHost(
                            ip=ip,
                            mac=getmacbyip(ip) or "unknown",
                            vendor=self._get_vendor(getmacbyip(ip)) if getmacbyip(ip) else "Unknown"
                        )
                        host.response_times.append(response_time)
                        self.hosts[ip] = host
                    else:
                        self.hosts[ip].last_seen = datetime.now()
                        self.hosts[ip].response_times.append(response_time)
                        
            except Exception as e:
                self.logger.debug(f"ICMP scan error for {ip}: {e}")
        
        return self.hosts
    
    def tcp_syn_scan(self, target_ip: str, 
                     ports: Optional[List[int]] = None,
                     timeout: int = 1) -> List[int]:
        """
        Perform TCP SYN scan on target
        
        Args:
            target_ip: Target IP address
            ports: List of ports to scan
            timeout: Timeout per port
            
        Returns:
            List of open ports
        """
        if not ports:
            ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 
                     443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443]
        
        open_ports = []
        
        for port in ports:
            try:
                response = sr1(
                    IP(dst=target_ip)/TCP(dport=port, flags='S'),
                    timeout=timeout,
                    verbose=False
                )
                
                if response:
                    if response.haslayer(TCP):
                        if response[TCP].flags == 0x12:  # SYN-ACK
                            open_ports.append(port)
                            # Send RST to close
                            send(
                                IP(dst=target_ip)/TCP(dport=port, flags='R'),
                                verbose=False
                            )
                    elif response.haslayer(ICMP):
                        # ICMP unreachable
                        pass
                        
            except Exception:
                continue
        
        # Update host info
        if target_ip in self.hosts:
            self.hosts[target_ip].open_ports = open_ports
        
        return open_ports
    
    def os_fingerprint(self, target_ip: str) -> Optional[str]:
        """
        Attempt OS fingerprinting
        
        Args:
            target_ip: Target IP
            
        Returns:
            Guessed OS or None
        """
        # Simple TTL-based OS detection
        try:
            response = sr1(
                IP(dst=target_ip)/ICMP(),
                timeout=2,
                verbose=False
            )
            
            if response and response.haslayer(IP):
                ttl = response[IP].ttl
                
                if ttl <= 32:
                    return "Windows"
                elif ttl <= 64:
                    return "Linux/Unix"
                elif ttl <= 128:
                    return "Windows"
                elif ttl > 128:
                    return "Network Device (Router/Switch)"
                    
        except Exception:
            pass
        
        return None
    
    def continuous_scan(self, interval: int = 30, 
                        callback: Optional[Callable] = None) -> bool:
        """
        Start continuous network scanning
        
        Args:
            interval: Scan interval in seconds
            callback: Callback function for updates
            
        Returns:
            True if started successfully
        """
        if self.is_scanning:
            return False
        
        self.is_scanning = True
        self._stop_event.clear()
        
        def scan_loop():
            while not self._stop_event.is_set():
                self.arp_scan()
                
                if callback:
                    try:
                        callback(self.hosts)
                    except Exception as e:
                        self.logger.error(f"Continuous scan callback error: {e}")
                
                # Wait for next scan
                self._stop_event.wait(interval)
        
        self._worker_thread = threading.Thread(target=scan_loop, daemon=True)
        self._worker_thread.start()
        
        self.logger.info(f"Started continuous scanning (interval: {interval}s)")
        return True
    
    def stop_continuous_scan(self):
        """Stop continuous scanning"""
        self._stop_event.set()
        self.is_scanning = False
        self.logger.info("Stopped continuous scanning")
    
    def add_callback(self, callback: Callable):
        """Add a callback for scan events"""
        self._callbacks.append(callback)
    
    def remove_callback(self, callback: Callable):
        """Remove a callback"""
        if callback in self._callbacks:
            self._callbacks.remove(callback)
    
    def get_online_hosts(self) -> List[DiscoveredHost]:
        """Get list of currently online hosts"""
        now = datetime.now()
        timeout = timedelta(minutes=5)
        return [h for h in self.hosts.values() 
                if h.is_online and (now - h.last_seen) < timeout]
    
    def get_offline_hosts(self) -> List[DiscoveredHost]:
        """Get list of hosts that went offline"""
        now = datetime.now()
        timeout = timedelta(minutes=5)
        return [h for h in self.hosts.values() 
                if not h.is_online or (now - h.last_seen) > timeout]
    
    def get_statistics(self) -> dict:
        """Get scan statistics"""
        online = self.get_online_hosts()
        offline = self.get_offline_hosts()
        
        vendors = defaultdict(int)
        for host in online:
            vendors[host.vendor] += 1
        
        return {
            "total_hosts": len(self.hosts),
            "online_hosts": len(online),
            "offline_hosts": len(offline),
            "vendors": dict(vendors),
            "network_range": self.network_range,
            "gateway": self.gateway_ip,
            "local_ip": self.local_ip,
        }
    
    def export_hosts(self, format: str = 'json') -> str:
        """
        Export discovered hosts
        
        Args:
            format: Export format (json, csv, text)
            
        Returns:
            Formatted string of hosts
        """
        import json
        import csv
        import io
        
        if format == 'json':
            return json.dumps([
                {
                    'ip': h.ip,
                    'mac': h.mac,
                    'vendor': h.vendor,
                    'hostname': h.hostname,
                    'first_seen': h.first_seen.isoformat(),
                    'last_seen': h.last_seen.isoformat(),
                    'open_ports': h.open_ports,
                }
                for h in self.hosts.values()
            ], indent=2)
        
        elif format == 'csv':
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(['IP', 'MAC', 'Vendor', 'Hostname', 'First Seen', 
                           'Last Seen', 'Open Ports'])
            for h in self.hosts.values():
                writer.writerow([h.ip, h.mac, h.vendor, h.hostname,
                               h.first_seen, h.last_seen, 
                               ';'.join(map(str, h.open_ports))])
            return output.getvalue()
        
        else:  # text
            lines = []
            for h in sorted(self.hosts.values(), key=lambda x: x.ip):
                ports = f" (Ports: {', '.join(map(str, h.open_ports))})" if h.open_ports else ""
                lines.append(f"{h.ip:15} {h.mac:17} {h.vendor:25} {h.hostname or 'N/A'}{ports}")
            return '\n'.join(lines)