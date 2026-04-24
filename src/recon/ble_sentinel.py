"""
NetworkSentinel - BLE Sentinel
Bluetooth Low Energy device scanning and identification
"""

import threading
import time
import struct
from typing import Dict, List, Optional, Callable, Set
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from collections import defaultdict
import re

from ..core.logger import get_logger


@dataclass
class BLEDevice:
    """Represents a discovered BLE device"""
    mac_address: str
    name: Optional[str] = None
    rssi: int = 0
    manufacturer: Optional[str] = None
    device_type: Optional[str] = None  # IoT, Phone, Laptop, etc.
    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)
    is_present: bool = True
    services: List[str] = field(default_factory=list)
    manufacturer_data: Dict[int, bytes] = field(default_factory=dict)
    signal_history: List[int] = field(default_factory=list)
    
    @property
    def avg_rssi(self) -> float:
        """Calculate average RSSI"""
        if not self.signal_history:
            return self.rssi
        return sum(self.signal_history) / len(self.signal_history)
    
    @property
    def distance_estimate(self) -> Optional[float]:
        """
        Estimate distance based on RSSI (very approximate)
        Returns distance in meters (rough estimate)
        """
        # Simple path loss model (TxPower - RSSI) / (10 * n)
        # n is path loss exponent (2-4 typically)
        tx_power = -59  # Typical TxPower at 1m
        if self.rssi == 0:
            return None
        
        ratio = self.rssi * 1.0 / tx_power
        if ratio < 1.0:
            return pow(ratio, 10)
        else:
            return None


class BLESentinel:
    """
    Bluetooth Low Energy scanner for IoT device discovery
    """
    
    # Known manufacturer IDs
    MANUFACTURER_IDS = {
        0x004C: "Apple",
        0x0075: "Samsung",
        0x0059: "Nordic Semiconductor",
        0x0006: "Microsoft",
        0x00E0: "Intel",
        0x01F5: "Google",
        0x00EF: "Fitbit",
        0x0116: "Xiaomi",
        0x0194: "Amazon",
        0x0013: "Texas Instruments",
        0x00B0: "Infineon",
        0x02E3: "Tile",
        0x0153: "Huawei",
        0x0162: "OPPO",
        0x0211: "Sony",
        0x0087: "Garmin",
        0x0128: "LG Electronics",
    }
    
    # BLE Service UUIDs for device type identification
    SERVICE_UUIDS = {
        "0000180a-0000-1000-8000-00805f9b34fb": "Device Information",
        "0000180f-0000-1000-8000-00805f9b34fb": "Battery Service",
        "0000181a-0000-1000-8000-00805f9b34fb": "Health Thermometer",
        "0000181d-0000-1000-8000-00805f9b34fb": "Human Interface Device",
        "0000183b-0000-1000-8000-00805f9b34fb": "Audio Input Control",
        "00001843-0000-1000-8000-00805f9b34fb": "Public Broadcast Profile",
    }
    
    def __init__(self, adapter_id: int = 0):
        """
        Initialize BLE scanner
        
        Args:
            adapter_id: Bluetooth adapter ID (usually 0)
        """
        self.adapter_id = adapter_id
        self.logger = get_logger()
        self.devices: Dict[str, BLEDevice] = {}
        self.is_scanning: bool = False
        self._stop_event = threading.Event()
        self._scan_thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable] = []
        
        # Try to import bleak for BLE scanning
        self._bleak_available = False
        try:
            from bleak import BleakScanner
            self.BleakScanner = BleakScanner
            self._bleak_available = True
        except ImportError:
            self.logger.warning("Bleak not available, BLE scanning disabled")
    
    def start_scan(self, duration: int = 30, 
                   callback: Optional[Callable] = None) -> bool:
        """
        Start BLE device scanning
        
        Args:
            duration: Scan duration in seconds (0 = infinite)
            callback: Callback for discovered devices
            
        Returns:
            True if scan started successfully
        """
        if not self._bleak_available:
            self.logger.error("BLE scanning not available (bleak not installed)")
            return False
        
        if self.is_scanning:
            return False
        
        self.is_scanning = True
        self._stop_event.clear()
        
        if callback:
            self._callbacks.append(callback)
        
        # Use synchronous scanning approach
        self._scan_thread = threading.Thread(target=self._sync_scan, args=(duration,))
        self._scan_thread.start()
        
        self.logger.info(f"Started BLE scanning (duration: {duration}s)")
        return True
    
    def _sync_scan(self, duration: int):
        """Synchronous BLE scanning using subprocess"""
        try:
            import subprocess
            import json
            
            # Use hcitool on Linux
            if self._is_linux():
                cmd = ["hcitool", "lescan", "--duplicates"]
                process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE
                )
                
                start_time = time.time()
                while not self._stop_event.is_set():
                    if duration > 0 and (time.time() - start_time) > duration:
                        break
                    
                    line = process.stdout.readline()
                    if line:
                        self._parse_hcitool_output(line.decode())
                    
                    time.sleep(0.1)
                
                process.terminate()
            
            self.is_scanning = False
            
        except Exception as e:
            self.logger.error(f"Sync BLE scan error: {e}")
            self.is_scanning = False
    
    def _parse_hcitool_output(self, line: str):
        """Parse hcitool lescan output"""
        # Format: LE Scan ... (MAC) (Name)
        match = re.search(r'([0-9A-Fa-f:]{17})\s+(.+)', line)
        if match:
            mac = match.group(1).lower()
            name = match.group(2).strip()
            
            if mac not in self.devices:
                device = BLEDevice(
                    mac_address=mac,
                    name=name if name != "(unknown)" else None
                )
                self.devices[mac] = device
            else:
                self.devices[mac].last_seen = datetime.now()
                if name != "(unknown)" and not self.devices[mac].name:
                    self.devices[mac].name = name
    
    def _process_ble_device(self, device, advertisement_data):
        """
        Process discovered BLE device
        
        Args:
            device: BLE device object
            advertisement_data: Advertisement data
        """
        mac = device.address.lower()
        
        if mac not in self.devices:
            ble_device = BLEDevice(
                mac_address=mac,
                name=device.name,
                rssi=device.rssi,
                services=list(advertisement_data.service_uuids)
            )
            
            # Extract manufacturer info
            if advertisement_data.manufacturer_data:
                for mfg_id, data in advertisement_data.manufacturer_data.items():
                    ble_device.manufacturer_data[mfg_id] = data
                    if mfg_id in self.MANUFACTURER_IDS:
                        ble_device.manufacturer = self.MANUFACTURER_IDS[mfg_id]
            
            # Determine device type
            ble_device.device_type = self._identify_device_type(ble_device)
            
            self.devices[mac] = ble_device
        else:
            # Update existing device
            self.devices[mac].rssi = device.rssi
            self.devices[mac].last_seen = datetime.now()
            self.devices[mac].signal_history.append(device.rssi)
            
            # Keep only last 20 readings
            if len(self.devices[mac].signal_history) > 20:
                self.devices[mac].signal_history = \
                    self.devices[mac].signal_history[-20:]
        
        # Notify callbacks
        for callback in self._callbacks:
            try:
                callback('device_discovered', self.devices[mac])
            except Exception as e:
                self.logger.error(f"BLE callback error: {e}")
    
    def _identify_device_type(self, device: BLEDevice) -> str:
        """
        Identify device type based on characteristics
        
        Args:
            device: BLE device
            
        Returns:
            Device type string
        """
        # Check manufacturer
        if device.manufacturer == "Apple":
            return "Apple Device"
        elif device.manufacturer == "Samsung":
            return "Samsung Device"
        elif device.manufacturer == "Fitbit":
            return "Fitness Tracker"
        elif device.manufacturer == "Garmin":
            return "Fitness Tracker"
        elif device.manufacturer == "Xiaomi":
            return "Xiaomi IoT Device"
        elif device.manufacturer == "Amazon":
            return "Amazon IoT Device"
        elif device.manufacturer == "Google":
            return "Google IoT Device"
        
        # Check services
        if "0000181d-0000-1000-8000-00805f9b34fb" in device.services:
            return "Input Device (HID)"
        
        if "0000180f-0000-1000-8000-00805f9b34fb" in device.services:
            return "Battery-powered Device"
        
        # Check name patterns
        if device.name:
            name_lower = device.name.lower()
            if any(x in name_lower for x in ['headphone', 'earbud', 'airpod', 'buds']):
                return "Audio Device"
            elif any(x in name_lower for x in ['watch', 'band', 'tracker']):
                return "Wearable"
            elif any(x in name_lower for x in ['speaker', 'sound']):
                return "Speaker"
            elif any(x in name_lower for x in ['light', 'bulb', 'lamp']):
                return "Smart Light"
            elif any(x in name_lower for x in ['plug', 'socket', 'switch']):
                return "Smart Plug/Switch"
            elif any(x in name_lower for x in ['thermostat', 'temp', 'sensor']):
                return "Environmental Sensor"
        
        return "Unknown BLE Device"
    
    def stop_scan(self):
        """Stop BLE scanning"""
        self._stop_event.set()
        self.is_scanning = False
        if self._scan_thread:
            self._scan_thread.join(timeout=5)
        self.logger.info("Stopped BLE scanning")
    
    def get_nearby_devices(self, min_rssi: int = -70) -> List[BLEDevice]:
        """
        Get devices with strong signal (nearby)
        
        Args:
            min_rssi: Minimum RSSI threshold
            
        Returns:
            List of nearby devices
        """
        return [d for d in self.devices.values() 
                if d.rssi >= min_rssi and d.is_present]
    
    def get_devices_by_type(self, device_type: str) -> List[BLEDevice]:
        """
        Get devices by type
        
        Args:
            device_type: Device type to filter
            
        Returns:
            List of matching devices
        """
        return [d for d in self.devices.values() 
                if d.device_type and device_type.lower() in d.device_type.lower()]
    
    def get_iot_devices(self) -> List[BLEDevice]:
        """Get all IoT devices"""
        iot_types = ['IoT', 'Smart', 'Sensor', 'Plug', 'Light', 'Switch', 
                     'Thermostat', 'Tracker', 'Wearable']
        return [d for d in self.devices.values() 
                if d.device_type and any(t in d.device_type for t in iot_types)]
    
    def get_statistics(self) -> dict:
        """Get BLE scan statistics"""
        device_types = defaultdict(int)
        manufacturers = defaultdict(int)
        
        for device in self.devices.values():
            if device.device_type:
                device_types[device.device_type] += 1
            if device.manufacturer:
                manufacturers[device.manufacturer] += 1
        
        return {
            "total_devices": len(self.devices),
            "active_devices": len([d for d in self.devices.values() if d.is_present]),
            "device_types": dict(device_types),
            "manufacturers": dict(manufacturers),
            "is_scanning": self.is_scanning,
        }
    
    def add_callback(self, callback: Callable):
        """Add callback for device discovery"""
        self._callbacks.append(callback)
    
    def remove_callback(self, callback: Callable):
        """Remove callback"""
        if callback in self._callbacks:
            self._callbacks.remove(callback)
    
    def _is_linux(self) -> bool:
        """Check if running on Linux"""
        import platform
        return platform.system() == "Linux"
    
    def export_devices(self, format: str = 'json') -> str:
        """
        Export discovered BLE devices
        
        Args:
            format: Export format (json, csv, text)
            
        Returns:
            Formatted string
        """
        import json
        import csv
        import io
        
        if format == 'json':
            return json.dumps([
                {
                    'mac': d.mac_address,
                    'name': d.name,
                    'rssi': d.rssi,
                    'manufacturer': d.manufacturer,
                    'device_type': d.device_type,
                    'services': d.services,
                    'first_seen': d.first_seen.isoformat(),
                    'last_seen': d.last_seen.isoformat(),
                }
                for d in self.devices.values()
            ], indent=2)
        
        elif format == 'csv':
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(['MAC', 'Name', 'RSSI', 'Manufacturer', 
                           'Type', 'First Seen', 'Last Seen'])
            for d in self.devices.values():
                writer.writerow([d.mac_address, d.name, d.rssi,
                               d.manufacturer, d.device_type,
                               d.first_seen, d.last_seen])
            return output.getvalue()
        
        else:  # text
            lines = []
            for d in sorted(self.devices.values(), key=lambda x: x.rssi, reverse=True):
                lines.append(f"{d.mac_address:17} {d.name or 'Unknown':20} "
                           f"RSSI: {d.rssi:4}  {d.device_type or 'Unknown'}")
            return '\n'.join(lines)