"""
NetworkSentinel - AI Anomaly Engine
Heuristic monitoring of packet volume and size to detect DDoS or data exfiltration
"""

import threading
import time
import numpy as np
from typing import Dict, List, Optional, Callable, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from collections import deque, defaultdict
from enum import Enum

from ..core.logger import get_logger


class ThreatLevel(Enum):
    """Threat severity levels"""
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AnomalyType(Enum):
    """Types of detected anomalies"""
    VOLUME_SPIKE = "volume_spike"  # Sudden increase in traffic
    PACKET_FLOOD = "packet_flood"  # Abnormal packet rate (DDoS)
    DATA_EXFILTRATION = "data_exfiltration"  # Large outbound transfers
    PORT_SCAN = "port_scan"  # Sequential port probing
    BEACONING = "beaconing"  # Regular outbound connections (C2)
    TRAFFIC_BURST = "traffic_burst"  # Sudden traffic pattern change
    UNUSUAL_PROTOCOL = "unusual_protocol"  # Unexpected protocol usage


@dataclass
class TrafficSample:
    """Single traffic measurement sample"""
    timestamp: datetime
    packet_count: int
    byte_count: int
    unique_sources: int
    unique_destinations: int
    protocols: Dict[str, int] = field(default_factory=dict)


@dataclass
class AnomalyAlert:
    """Detected anomaly alert"""
    anomaly_type: AnomalyType
    threat_level: ThreatLevel
    description: str
    timestamp: datetime = field(default_factory=datetime.now)
    details: Dict = field(default_factory=dict)
    source_ips: List[str] = field(default_factory=list)
    confidence: float = 0.0


class AnomalyEngine:
    """
    AI Anomaly Engine
    Uses statistical analysis and machine learning to detect network anomalies
    """
    
    def __init__(self, window_size: int = 100, threshold_std: float = 2.0):
        """
        Initialize anomaly engine
        
        Args:
            window_size: Number of samples for baseline calculation
            threshold_std: Standard deviations for anomaly threshold
        """
        self.logger = get_logger()
        self.window_size = window_size
        self.threshold_std = threshold_std
        
        # Traffic history
        self.samples: deque = deque(maxlen=window_size)
        self.packet_rates: deque = deque(maxlen=window_size)
        self.byte_rates: deque = deque(maxlen=window_size)
        
        # Baseline statistics
        self.baseline_packet_rate: float = 0.0
        self.baseline_byte_rate: float = 0.0
        self.baseline_std_packet: float = 0.0
        self.baseline_std_byte: float = 0.0
        
        # Detection state
        self.is_monitoring: bool = False
        self._stop_event = threading.Event()
        self._monitor_thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable] = []
        
        # Alerts
        self.alerts: List[AnomalyAlert] = []
        self.alert_cooldown: Dict[str, datetime] = {}  # Prevent alert spam
        
        # IP tracking for source analysis
        self.ip_traffic: Dict[str, Dict] = defaultdict(lambda: {
            'packet_count': 0,
            'byte_count': 0,
            'first_seen': None,
            'last_seen': None,
            'ports_accessed': set()
        })
        
        # Start time
        self.start_time: Optional[datetime] = None
        
        self.logger.info("Anomaly Engine initialized")
    
    def start_monitoring(self, callback: Optional[Callable] = None) -> bool:
        """
        Start network traffic monitoring
        
        Args:
            callback: Callback for anomaly alerts
            
        Returns:
            True if started
        """
        if self.is_monitoring:
            return False
        
        self.is_monitoring = True
        self._stop_event.clear()
        self.start_time = datetime.now()
        
        if callback:
            self._callbacks.append(callback)
        
        self._monitor_thread = threading.Thread(target=self._monitor_loop)
        self._monitor_thread.start()
        
        self.logger.info("Started anomaly monitoring")
        return True
    
    def _monitor_loop(self):
        """Main monitoring loop"""
        try:
            while not self._stop_event.is_set():
                # Calculate current rates
                self._calculate_rates()
                
                # Check for anomalies
                self._detect_anomalies()
                
                # Update baseline periodically
                if len(self.samples) >= self.window_size:
                    self._update_baseline()
                
                # Sleep
                self._stop_event.wait(1.0)
            
        except Exception as e:
            self.logger.error(f"Anomaly monitoring error: {e}")
        finally:
            self.is_monitoring = False
    
    def add_sample(self, packet_count: int, byte_count: int,
                  unique_sources: int = 0, unique_destinations: int = 0,
                  protocols: Optional[Dict[str, int]] = None):
        """
        Add a traffic sample for analysis
        
        Args:
            packet_count: Number of packets in sample period
            byte_count: Number of bytes in sample period
            unique_sources: Count of unique source IPs
            unique_destinations: Count of unique destination IPs
            protocols: Protocol distribution
        """
        sample = TrafficSample(
            timestamp=datetime.now(),
            packet_count=packet_count,
            byte_count=byte_count,
            unique_sources=unique_sources,
            unique_destinations=unique_destinations,
            protocols=protocols or {}
        )
        
        self.samples.append(sample)
        self.packet_rates.append(packet_count)
        self.byte_rates.append(byte_count)
    
    def _calculate_rates(self):
        """Calculate current traffic rates"""
        if len(self.packet_rates) < 2:
            return
        
        # Current rate (last sample)
        current_packet_rate = self.packet_rates[-1]
        current_byte_rate = self.byte_rates[-1]
        
        # Check if significantly different from baseline
        if self.baseline_packet_rate > 0:
            packet_deviation = abs(current_packet_rate - self.baseline_packet_rate)
            if packet_deviation > self.baseline_std_packet * self.threshold_std:
                self._trigger_alert(
                    AnomalyType.VOLUME_SPIKE,
                    f"Packet rate {current_packet_rate} deviates from baseline {self.baseline_packet_rate:.0f}",
                    {'current_rate': current_packet_rate, 'baseline': self.baseline_packet_rate}
                )
    
    def _detect_anomalies(self):
        """Detect various types of anomalies"""
        if len(self.samples) < 5:
            return
        
        # Check for packet flood (DDoS indicator)
        self._check_packet_flood()
        
        # Check for data exfiltration
        self._check_data_exfiltration()
        
        # Check for port scanning
        self._check_port_scan()
        
        # Check for beaconing behavior
        self._check_beaconing()
    
    def _check_packet_flood(self):
        """Detect packet flood attacks"""
        if len(self.packet_rates) < 5:
            return
        
        recent = list(self.packet_rates)[-5:]
        avg_recent = np.mean(recent)
        
        if self.baseline_packet_rate > 0:
            ratio = avg_recent / self.baseline_packet_rate
            
            if ratio > 10:  # 10x baseline
                self._trigger_alert(
                    AnomalyType.PACKET_FLOOD,
                    ThreatLevel.HIGH,
                    f"Potential DDoS: packet rate {ratio:.1f}x above baseline",
                    {'ratio': ratio, 'current_rate': avg_recent, 'baseline': self.baseline_packet_rate}
                )
            elif ratio > 5:
                self._trigger_alert(
                    AnomalyType.PACKET_FLOOD,
                    ThreatLevel.MEDIUM,
                    f"Elevated traffic: packet rate {ratio:.1f}x above baseline",
                    {'ratio': ratio, 'current_rate': avg_recent, 'baseline': self.baseline_packet_rate}
                )
    
    def _check_data_exfiltration(self):
        """Detect potential data exfiltration"""
        if len(self.samples) < 10:
            return
        
        # Check for sustained high outbound traffic
        recent_bytes = list(self.byte_rates)[-10:]
        avg_bytes = np.mean(recent_bytes)
        
        if self.baseline_byte_rate > 0:
            ratio = avg_bytes / self.baseline_byte_rate
            
            if ratio > 5:  # 5x baseline sustained
                self._trigger_alert(
                    AnomalyType.DATA_EXFILTRATION,
                    ThreatLevel.HIGH,
                    f"Potential data exfiltration: byte rate {ratio:.1f}x above baseline",
                    {'ratio': ratio, 'current_rate': avg_bytes, 'baseline': self.baseline_byte_rate}
                )
    
    def _check_port_scan(self):
        """Detect port scanning activity"""
        # Check IP traffic patterns
        for ip, data in self.ip_traffic.items():
            ports = data.get('ports_accessed', set())
            if len(ports) > 20:  # Accessed many ports
                packet_count = data.get('packet_count', 0)
                if packet_count < len(ports) * 3:  # Low packets per port = scan
                    self._trigger_alert(
                        AnomalyType.PORT_SCAN,
                        ThreatLevel.MEDIUM,
                        f"Port scan detected from {ip}: {len(ports)} ports",
                        {'source_ip': ip, 'ports_scanned': len(ports)}
                    )
    
    def _check_beaconing(self):
        """Detect beaconing behavior (C2 communication)"""
        if len(self.samples) < 20:
            return
        
        # Look for regular intervals in traffic patterns
        byte_values = list(self.byte_rates)[-20:]
        
        # Calculate inter-arrival times of significant traffic
        intervals = []
        last_significant = None
        
        for i, val in enumerate(byte_values):
            if val > self.baseline_byte_rate * 1.5:
                if last_significant is not None:
                    intervals.append(i - last_significant)
                last_significant = i
        
        if len(intervals) >= 4:
            # Check if intervals are regular
            interval_std = np.std(intervals)
            interval_mean = np.mean(intervals)
            
            if interval_mean > 0 and interval_std / interval_mean < 0.2:  # Low variance = regular
                self._trigger_alert(
                    AnomalyType.BEACONING,
                    ThreatLevel.HIGH,
                    f"Potential C2 beaconing detected: regular {interval_mean:.1f}s intervals",
                    {'interval_mean': interval_mean, 'interval_std': interval_std}
                )
    
    def _trigger_alert(self, anomaly_type: AnomalyType,
                      description: str, details: Dict = None,
                      threat_level: Optional[ThreatLevel] = None):
        """Trigger an anomaly alert"""
        # Determine threat level if not specified
        if threat_level is None:
            if anomaly_type in [AnomalyType.PACKET_FLOOD, AnomalyType.DATA_EXFILTRATION]:
                threat_level = ThreatLevel.HIGH
            elif anomaly_type in [AnomalyType.PORT_SCAN, AnomalyType.BEACONING]:
                threat_level = ThreatLevel.MEDIUM
            else:
                threat_level = ThreatLevel.LOW
        
        # Check cooldown (prevent alert spam)
        alert_key = f"{anomaly_type.value}"
        now = datetime.now()
        if alert_key in self.alert_cooldown:
            last_alert = self.alert_cooldown[alert_key]
            if (now - last_alert).total_seconds() < 60:  # 1 minute cooldown
                return
        
        # Create alert
        alert = AnomalyAlert(
            anomaly_type=anomaly_type,
            threat_level=threat_level,
            description=description,
            details=details or {},
            confidence=self._calculate_confidence(anomaly_type, details)
        )
        
        self.alerts.append(alert)
        self.alert_cooldown[alert_key] = now
        
        self.logger.warning(f"[ANOMALY] {threat_level.value.upper()}: {description}")
        
        # Notify callbacks
        self._notify_callbacks('anomaly_detected', alert)
    
    def _calculate_confidence(self, anomaly_type: AnomalyType,
                            details: Dict) -> float:
        """Calculate confidence score for detection"""
        # Base confidence by anomaly type
        base_confidence = {
            AnomalyType.VOLUME_SPIKE: 0.6,
            AnomalyType.PACKET_FLOOD: 0.8,
            AnomalyType.DATA_EXFILTRATION: 0.7,
            AnomalyType.PORT_SCAN: 0.75,
            AnomalyType.BEACONING: 0.65,
            AnomalyType.TRAFFIC_BURST: 0.5,
            AnomalyType.UNUSUAL_PROTOCOL: 0.6,
        }
        
        confidence = base_confidence.get(anomaly_type, 0.5)
        
        # Adjust based on details
        if details:
            if 'ratio' in details and details['ratio'] > 10:
                confidence = min(1.0, confidence + 0.2)
        
        return min(1.0, confidence)
    
    def _update_baseline(self):
        """Update baseline statistics from recent samples"""
        if len(self.packet_rates) >= self.window_size:
            self.baseline_packet_rate = np.mean(list(self.packet_rates))
            self.baseline_std_packet = np.std(list(self.packet_rates))
        
        if len(self.byte_rates) >= self.window_size:
            self.baseline_byte_rate = np.mean(list(self.byte_rates))
            self.baseline_std_byte = np.std(list(self.byte_rates))
    
    def stop_monitoring(self):
        """Stop monitoring"""
        self._stop_event.set()
        self.is_monitoring = False
        if self._monitor_thread:
            self._monitor_thread.join(timeout=5)
        self.logger.info("Stopped anomaly monitoring")
    
    def add_callback(self, callback: Callable):
        """Add callback for alerts"""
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
        """Get monitoring statistics"""
        return {
            "is_monitoring": self.is_monitoring,
            "samples_collected": len(self.samples),
            "alerts_triggered": len(self.alerts),
            "baseline_packet_rate": self.baseline_packet_rate,
            "baseline_byte_rate": self.baseline_byte_rate,
            "alerts_by_type": self._count_alerts_by_type(),
            "duration": (datetime.now() - self.start_time).total_seconds() 
                       if self.start_time else 0,
        }
    
    def _count_alerts_by_type(self) -> Dict[str, int]:
        """Count alerts by type"""
        counts = defaultdict(int)
        for alert in self.alerts:
            counts[alert.anomaly_type.value] += 1
        return dict(counts)
    
    def get_recent_alerts(self, count: int = 10) -> List[Dict]:
        """Get recent alerts"""
        return [
            {
                'type': a.anomaly_type.value,
                'level': a.threat_level.value,
                'description': a.description,
                'timestamp': a.timestamp.isoformat(),
                'confidence': a.confidence,
                'details': a.details,
            }
            for a in self.alerts[-count:]
        ]
    
    def export_results(self, format: str = 'json') -> str:
        """Export analysis results"""
        import json
        
        return json.dumps({
            "statistics": self.get_statistics(),
            "recent_alerts": self.get_recent_alerts(50),
        }, indent=2)