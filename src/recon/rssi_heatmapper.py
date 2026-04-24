"""
NetworkSentinel - RSSI Heatmapper
Visual signal strength mapping to find physical location of routers
"""

import threading
import time
import math
import json
from typing import Dict, List, Optional, Callable, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from collections import defaultdict
import numpy as np

from scapy.all import (
    RadioTap, Dot11, Dot11Beacon, sniff, conf, get_if_hwaddr
)

from ..core.logger import get_logger


@dataclass
class SignalReading:
    """Single signal strength reading"""
    bssid: str
    ssid: str
    rssi: int
    timestamp: datetime = field(default_factory=datetime.now)
    x: float = 0.0  # Position coordinates
    y: float = 0.0
    z: float = 0.0


@dataclass
class HeatmapPoint:
    """A point in the heatmap with averaged signal"""
    x: float
    y: float
    readings: List[int] = field(default_factory=list)
    
    @property
    def avg_rssi(self) -> float:
        """Average RSSI at this point"""
        if not self.readings:
            return 0
        return sum(self.readings) / len(self.readings)
    
    @property
    def reading_count(self) -> int:
        """Number of readings"""
        return len(self.readings)


class RSSIHeatmapper:
    """
    RSSI-based signal strength heatmapper
    Creates visual maps of Wi-Fi signal strength for locating routers
    """
    
    # Path loss model constants
    TX_POWER = -30  # Transmit power in dBm at 1 meter (typical)
    PATH_LOSS_EXPONENT = 2.5  # Environment-dependent (2=free space, 3-4=indoor)
    NOISE_FLOOR = -100  # Minimum detectable signal
    
    def __init__(self, interface: Optional[str] = None):
        """
        Initialize RSSI heatmapper
        
        Args:
            interface: Wi-Fi interface to use
        """
        self.interface = interface
        self.logger = get_logger()
        self.readings: List[SignalReading] = []
        self.heatmap: Dict[str, Dict[str, HeatmapPoint]] = {}  # BSSID -> grid -> point
        self.current_position: Tuple[float, float, float] = (0.0, 0.0, 0.0)
        self.is_mapping: bool = False
        self._stop_event = threading.Event()
        self._scan_thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable] = []
        
        # Grid settings
        self.grid_size: float = 1.0  # meters between grid points
        self.map_bounds: Tuple[float, float, float, float] = (-10, 10, -10, 10)  # (min_x, max_x, min_y, max_y)
        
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
    
    def set_position(self, x: float, y: float, z: float = 0.0):
        """
        Set current position for mapping
        
        Args:
            x: X coordinate (meters)
            y: Y coordinate (meters)
            z: Z coordinate (height, meters)
        """
        self.current_position = (x, y, z)
    
    def start_mapping(self, target_bssid: Optional[str] = None,
                      duration: int = 120,
                      callback: Optional[Callable] = None) -> bool:
        """
        Start signal strength mapping
        
        Args:
            target_bssid: Specific BSSID to map (None = all networks)
            duration: Mapping duration in seconds
            callback: Callback for new readings
            
        Returns:
            True if mapping started
        """
        if self.is_mapping:
            return False
        
        self.is_mapping = True
        self._stop_event.clear()
        
        if callback:
            self._callbacks.append(callback)
        
        self._scan_thread = threading.Thread(
            target=self._mapping_loop, 
            args=(target_bssid, duration)
        )
        self._scan_thread.start()
        
        self.logger.info(f"Started RSSI heatmapping (target: {target_bssid or 'all'}, duration: {duration}s)")
        return True
    
    def _mapping_loop(self, target_bssid: Optional[str], duration: int):
        """Main mapping loop"""
        try:
            start_time = time.time()
            
            def packet_handler(pkt):
                self._process_packet(pkt, target_bssid)
                
                # Check duration
                if duration > 0 and (time.time() - start_time) > duration:
                    self._stop_event.set()
            
            # Sniff for beacon frames
            sniff(
                iface=self.interface,
                prn=packet_handler,
                store=0,
                stop_filter=lambda x: self._stop_event.is_set()
            )
            
        except Exception as e:
            self.logger.error(f"Heatmapper scan error: {e}")
        finally:
            self.is_mapping = False
    
    def _process_packet(self, pkt, target_bssid: Optional[str]):
        """Process captured packet for signal strength"""
        if not pkt.haslayer(Dot11Beacon):
            return
        
        try:
            bssid = pkt[Dot11].addr2
            
            # Filter by target if specified
            if target_bssid and bssid != target_bssid:
                return
            
            # Extract SSID
            ssid_info = pkt[Dot11Elt].info
            ssid = ssid_info.decode('utf-8', errors='ignore') if ssid_info else "<hidden>"
            
            # Extract RSSI
            rssi = self._extract_rssi(pkt)
            if rssi == 0:
                return
            
            # Create reading
            reading = SignalReading(
                bssid=bssid,
                ssid=ssid,
                rssi=rssi,
                x=self.current_position[0],
                y=self.current_position[1],
                z=self.current_position[2]
            )
            
            self.readings.append(reading)
            
            # Update heatmap grid
            self._update_heatmap(reading)
            
            # Notify callbacks
            self._notify_callbacks('reading', reading)
            
        except Exception as e:
            self.logger.debug(f"Error processing packet: {e}")
    
    def _extract_rssi(self, pkt) -> int:
        """Extract RSSI from packet"""
        try:
            if hasattr(pkt, 'dBm_AntSignal') and pkt.dBm_AntSignal:
                return pkt.dBm_AntSignal
            elif hasattr(pkt, 'notacked'):
                return pkt.notacked
        except Exception:
            pass
        return 0
    
    def _update_heatmap(self, reading: SignalReading):
        """Update heatmap grid with new reading"""
        # Calculate grid cell
        grid_x = round(reading.x / self.grid_size) * self.grid_size
        grid_y = round(reading.y / self.grid_size) * self.grid_size
        grid_key = f"{grid_x},{grid_y}"
        
        if reading.bssid not in self.heatmap:
            self.heatmap[reading.bssid] = {}
        
        if grid_key not in self.heatmap[reading.bssid]:
            self.heatmap[reading.bssid][grid_key] = HeatmapPoint(x=grid_x, y=grid_y)
        
        self.heatmap[reading.bssid][grid_key].readings.append(reading.rssi)
    
    def add_manual_reading(self, bssid: str, ssid: str, rssi: int,
                          x: float, y: float, z: float = 0.0):
        """
        Add a manual signal reading
        
        Args:
            bssid: Network BSSID
            ssid: Network SSID
            rssi: Signal strength in dBm
            x, y, z: Position coordinates
        """
        reading = SignalReading(
            bssid=bssid,
            ssid=ssid,
            rssi=rssi,
            x=x, y=y, z=z
        )
        self.readings.append(reading)
        self._update_heatmap(reading)
    
    def estimate_distance(self, rssi: int, tx_power: int = TX_POWER,
                         n: float = PATH_LOSS_EXPONENT) -> float:
        """
        Estimate distance from RSSI using path loss model
        
        Args:
            rssi: Received signal strength (dBm)
            tx_power: Transmit power at 1m (dBm)
            n: Path loss exponent
            
        Returns:
            Estimated distance in meters
        """
        if rssi >= tx_power:
            return 1.0  # Very close
        
        # Log-distance path loss model
        distance = 10 ** ((tx_power - rssi) / (10 * n))
        return max(1.0, min(distance, 100.0))  # Clamp to reasonable range
    
    def locate_ap(self, bssid: Optional[str] = None) -> Optional[Tuple[float, float]]:
        """
        Estimate AP location based on signal strength readings
        
        Args:
            bssid: Target BSSID (None = use all)
            
        Returns:
            Estimated (x, y) coordinates of AP
        """
        target_readings = []
        
        for reading in self.readings:
            if bssid is None or reading.bssid == bssid:
                target_readings.append(reading)
        
        if not target_readings:
            return None
        
        # Weighted centroid method (stronger signals = more weight)
        total_weight = 0.0
        weighted_x = 0.0
        weighted_y = 0.0
        
        for reading in target_readings:
            # Convert RSSI to weight (stronger signal = higher weight)
            weight = 1.0 / (abs(reading.rssi) + 1)
            weighted_x += reading.x * weight
            weighted_y += reading.y * weight
            total_weight += weight
        
        if total_weight == 0:
            return None
        
        est_x = weighted_x / total_weight
        est_y = weighted_y / total_weight
        
        return (est_x, est_y)
    
    def generate_heatmap_data(self, bssid: Optional[str] = None,
                             resolution: float = 0.5) -> Dict:
        """
        Generate interpolated heatmap data
        
        Args:
            bssid: Target BSSID
            resolution: Interpolation resolution in meters
            
        Returns:
            Dictionary with heatmap data for visualization
        """
        target_heatmap = {}
        
        if bssid:
            if bssid in self.heatmap:
                target_heatmap = self.heatmap[bssid]
        else:
            # Merge all heatmaps
            for ap_heatmap in self.heatmap.values():
                target_heatmap.update(ap_heatmap)
        
        if not target_heatmap:
            return {"points": [], "bounds": self.map_bounds}
        
        # Generate grid points
        min_x, max_x, min_y, max_y = self.map_bounds
        points = []
        
        x = min_x
        while x <= max_x:
            y = min_y
            while y <= max_y:
                # Find nearest grid point
                grid_x = round(x / self.grid_size) * self.grid_size
                grid_y = round(y / self.grid_size) * self.grid_size
                grid_key = f"{grid_x},{grid_y}"
                
                if grid_key in target_heatmap:
                    rssi = target_heatmap[grid_key].avg_rssi
                else:
                    # Interpolate from nearby points
                    rssi = self._interpolate_rssi(x, y, target_heatmap)
                
                if rssi != 0:
                    points.append({
                        "x": x,
                        "y": y,
                        "rssi": rssi,
                        "color": self._rssi_to_color(rssi)
                    })
                
                y += resolution
            x += resolution
        
        return {
            "points": points,
            "bounds": self.map_bounds,
            "reading_count": len(self.readings),
            "grid_points": len(target_heatmap)
        }
    
    def _interpolate_rssi(self, x: float, y: float,
                         heatmap: Dict[str, HeatmapPoint]) -> float:
        """Interpolate RSSI at a point from nearby readings"""
        if not heatmap:
            return 0.0
        
        total_weight = 0.0
        weighted_rssi = 0.0
        
        for point in heatmap.values():
            distance = math.sqrt((x - point.x) ** 2 + (y - point.y) ** 2)
            if distance < self.grid_size * 3:  # Only consider nearby points
                weight = 1.0 / (distance + 0.1)
                weighted_rssi += point.avg_rssi * weight
                total_weight += weight
        
        if total_weight > 0:
            return weighted_rssi / total_weight
        return 0.0
    
    def _rssi_to_color(self, rssi: float) -> str:
        """Convert RSSI to color for visualization"""
        # Color gradient: red (strong) -> yellow -> green -> blue (weak)
        if rssi >= -50:
            return "#FF0000"  # Red (excellent)
        elif rssi >= -60:
            return "#FFA500"  # Orange (good)
        elif rssi >= -70:
            return "#FFFF00"  # Yellow (fair)
        elif rssi >= -80:
            return "#00FF00"  # Green (weak)
        else:
            return "#0000FF"  # Blue (very weak)
    
    def stop_mapping(self):
        """Stop mapping"""
        self._stop_event.set()
        self.is_mapping = False
        if self._scan_thread:
            self._scan_thread.join(timeout=5)
        self.logger.info("Stopped RSSI heatmapping")
    
    def add_callback(self, callback: Callable):
        """Add callback for readings"""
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
        """Get mapping statistics"""
        if not self.readings:
            return {
                "total_readings": 0,
                "networks_mapped": 0,
                "coverage_area": 0,
            }
        
        rssi_values = [r.rssi for r in self.readings]
        
        return {
            "total_readings": len(self.readings),
            "networks_mapped": len(self.heatmap),
            "avg_rssi": np.mean(rssi_values),
            "min_rssi": min(rssi_values),
            "max_rssi": max(rssi_values),
            "coverage_area": len(set(f"{r.x},{r.y}" for r in self.readings)) * (self.grid_size ** 2),
            "is_mapping": self.is_mapping,
        }
    
    def export_readings(self, format: str = 'json') -> str:
        """
        Export signal readings
        
        Args:
            format: Export format
            
        Returns:
            Formatted string
        """
        if format == 'json':
            return json.dumps([
                {
                    'bssid': r.bssid,
                    'ssid': r.ssid,
                    'rssi': r.rssi,
                    'x': r.x,
                    'y': r.y,
                    'z': r.z,
                    'timestamp': r.timestamp.isoformat(),
                }
                for r in self.readings
            ], indent=2)
        
        elif format == 'csv':
            import csv
            import io
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(['BSSID', 'SSID', 'RSSI', 'X', 'Y', 'Z', 'Timestamp'])
            for r in self.readings:
                writer.writerow([r.bssid, r.ssid, r.rssi, r.x, r.y, r.z, r.timestamp])
            return output.getvalue()
        
        else:  # text
            lines = []
            lines.append(f"{'BSSID':17} {'SSID':20} {'RSSI':5} {'X':8} {'Y':8} {'Z':5}")
            lines.append("-" * 75)
            for r in self.readings[-50:]:  # Last 50 readings
                lines.append(f"{r.bssid:17} {r.ssid:20} {r.rssi:5} {r.x:8.1f} {r.y:8.1f} {r.z:5.1f}")
            return '\n'.join(lines)
    
    def create_ascii_heatmap(self, bssid: Optional[str] = None,
                            width: int = 60, height: int = 30) -> str:
        """
        Create ASCII art heatmap for terminal display
        
        Args:
            bssid: Target BSSID
            width: Map width in characters
            height: Map height in characters
            
        Returns:
            ASCII heatmap string
        """
        data = self.generate_heatmap_data(bssid, resolution=1.0)
        
        if not data["points"]:
            return "No data available for heatmap"
        
        # Create grid
        grid = [[' ' for _ in range(width)] for _ in range(height)]
        
        min_x, max_x, min_y, max_y = data["bounds"]
        x_range = max_x - min_x
        y_range = max_y - min_y
        
        for point in data["points"]:
            # Map coordinates to grid
            gx = int((point["x"] - min_x) / x_range * (width - 1))
            gy = int((point["y"] - min_y) / y_range * (height - 1))
            
            if 0 <= gx < width and 0 <= gy < height:
                # Map RSSI to character
                rssi = point["rssi"]
                if rssi >= -50:
                    char = "█"  # Excellent
                elif rssi >= -60:
                    char = "▓"  # Good
                elif rssi >= -70:
                    char = "▒"  # Fair
                elif rssi >= -80:
                    char = "░"  # Weak
                else:
                    char = "."  # Very weak
                
                grid[gy][gx] = char
        
        # Build output
        lines = []
        lines.append("RSSI Signal Strength Heatmap")
        lines.append("=" * (width + 10))
        
        for row in reversed(grid):  # Flip Y axis
            lines.append("|" + "".join(row) + "|")
        
        lines.append("")
        lines.append("Legend: █ Excellent  ▓ Good  ▒ Fair  ░ Weak  . Very Weak")
        
        return "\n".join(lines)