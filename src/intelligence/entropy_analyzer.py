"""
NetworkSentinel - Entropy-Based Defender
Analyzing packet payload randomness to detect hidden encrypted channels
"""

import math
import threading
import numpy as np
from typing import Dict, List, Optional, Callable, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from collections import Counter, defaultdict

from ..core.logger import get_logger


@dataclass
class EntropySample:
    """Single entropy measurement"""
    timestamp: datetime
    entropy: float
    data_length: int
    source_ip: str
    dest_ip: str
    protocol: str
    is_encrypted: bool = False
    encryption_type: Optional[str] = None


@dataclass
class EntropyAlert:
    """Alert for suspicious entropy patterns"""
    alert_type: str
    description: str
    entropy_value: float
    threshold: float
    source_ip: str
    dest_ip: str
    timestamp: datetime = field(default_factory=datetime.now)
    confidence: float = 0.0


class EntropyAnalyzer:
    """
    Entropy-Based Defender
    Detects encrypted or obfuscated communication by analyzing data randomness
    
    High entropy (~8 bits/byte) indicates encrypted or compressed data
    Low entropy indicates plaintext or structured data
    """
    
    # Entropy thresholds
    PLAINTEXT_THRESHOLD = 4.5  # Below this = likely plaintext
    ENCRYPTED_THRESHOLD = 7.0  # Above this = likely encrypted
    COMPRESSED_THRESHOLD = 7.5  # Above this = likely compressed
    
    def __init__(self, sample_size: int = 1024):
        """
        Initialize entropy analyzer
        
        Args:
            sample_size: Number of bytes to analyze per sample
        """
        self.logger = get_logger()
        self.sample_size = sample_size
        
        # Entropy history
        self.samples: List[EntropySample] = []
        self.entropy_history: List[float] = []
        
        # Detection state
        self.is_analyzing: bool = False
        self._stop_event = threading.Event()
        self._analysis_thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable] = []
        
        # Alerts
        self.alerts: List[EntropyAlert] = []
        
        # IP entropy profiles
        self.ip_profiles: Dict[str, Dict] = defaultdict(lambda: {
            'samples': [],
            'avg_entropy': 0.0,
            'encrypted_count': 0,
            'total_samples': 0
        })
        
        # Known protocol entropy baselines
        self.protocol_baselines = {
            'HTTP': 4.0,
            'HTTPS': 7.8,
            'DNS': 3.5,
            'FTP': 3.8,
            'SSH': 7.5,
            'SMTP': 4.2,
            'TLS': 7.8,
        }
        
        self.logger.info("Entropy Analyzer initialized")
    
    def calculate_entropy(self, data: bytes) -> float:
        """
        Calculate Shannon entropy of data
        
        Args:
            data: Raw bytes to analyze
            
        Returns:
            Entropy in bits per byte (0-8)
        """
        if not data or len(data) == 0:
            return 0.0
        
        # Count byte frequencies
        byte_counts = Counter(data)
        total_bytes = len(data)
        
        # Calculate entropy
        entropy = 0.0
        for count in byte_counts.values():
            if count > 0:
                probability = count / total_bytes
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    def calculate_chi_square(self, data: bytes) -> float:
        """
        Calculate chi-square statistic for randomness test
        
        Args:
            data: Raw bytes to analyze
            
        Returns:
            Chi-square value (lower = more random)
        """
        if not data or len(data) == 0:
            return 0.0
        
        byte_counts = Counter(data)
        expected = len(data) / 256  # Expected count per byte value
        
        chi_square = sum(
            ((count - expected) ** 2) / expected
            for count in byte_counts.values()
        )
        
        return chi_square
    
    def calculate_serial_correlation(self, data: bytes) -> float:
        """
        Calculate serial correlation coefficient
        
        Args:
            data: Raw bytes to analyze
            
        Returns:
            Correlation coefficient (-1 to 1, closer to 0 = more random)
        """
        if not data or len(data) < 2:
            return 0.0
        
        n = len(data)
        mean = sum(data) / n
        
        # Calculate numerator and denominator
        numerator = sum(
            (data[i] - mean) * (data[(i + 1) % n] - mean)
            for i in range(n - 1)
        )
        denominator = sum((x - mean) ** 2 for x in data)
        
        if denominator == 0:
            return 0.0
        
        return numerator / denominator
    
    def analyze_packet(self, data: bytes, source_ip: str,
                      dest_ip: str, protocol: str) -> Optional[EntropySample]:
        """
        Analyze a packet's payload for entropy
        
        Args:
            data: Packet payload
            source_ip: Source IP address
            dest_ip: Destination IP address
            protocol: Protocol name
            
        Returns:
            EntropySample if analyzed
        """
        if len(data) < 10:  # Skip very small packets
            return None
        
        # Sample data if too large
        if len(data) > self.sample_size:
            # Take samples from beginning, middle, and end
            chunk_size = self.sample_size // 3
            sample_data = (
                data[:chunk_size] +
                data[len(data)//2:len(data)//2 + chunk_size] +
                data[-chunk_size:]
            )
        else:
            sample_data = data
        
        # Calculate entropy
        entropy = self.calculate_entropy(sample_data)
        
        # Determine if encrypted
        is_encrypted = entropy >= self.ENCRYPTED_THRESHOLD
        
        # Determine encryption type
        encryption_type = None
        if is_encrypted:
            if entropy >= self.COMPRESSED_THRESHOLD:
                encryption_type = "compressed_or_strong_encryption"
            else:
                # Check against known protocol baselines
                for proto, baseline in self.protocol_baselines.items():
                    if abs(entropy - baseline) < 0.5:
                        encryption_type = proto
                        break
                if not encryption_type:
                    encryption_type = "unknown_encrypted"
        
        # Create sample
        sample = EntropySample(
            timestamp=datetime.now(),
            entropy=entropy,
            data_length=len(data),
            source_ip=source_ip,
            dest_ip=dest_ip,
            protocol=protocol,
            is_encrypted=is_encrypted,
            encryption_type=encryption_type
        )
        
        self.samples.append(sample)
        self.entropy_history.append(entropy)
        
        # Update IP profile
        profile = self.ip_profiles[source_ip]
        profile['samples'].append(entropy)
        profile['total_samples'] += 1
        if is_encrypted:
            profile['encrypted_count'] += 1
        profile['avg_entropy'] = np.mean(profile['samples'][-100:])
        
        # Check for anomalies
        self._check_anomalies(sample)
        
        return sample
    
    def _check_anomalies(self, sample: EntropySample):
        """Check for anomalous entropy patterns"""
        # Check for hidden encrypted channels on plaintext protocols
        if sample.protocol in ['HTTP', 'DNS', 'FTP'] and sample.is_encrypted:
            self._trigger_alert(
                "hidden_encrypted_channel",
                f"Encrypted traffic on {sample.protocol}: entropy={sample.entropy:.2f}",
                sample
            )
        
        # Check for consistently high entropy from single source
        profile = self.ip_profiles[sample.source_ip]
        if profile['total_samples'] >= 10:
            encrypted_ratio = profile['encrypted_count'] / profile['total_samples']
            if encrypted_ratio > 0.9 and profile['avg_entropy'] > 7.5:
                self._trigger_alert(
                    "sustained_encrypted_traffic",
                    f"Sustained encrypted traffic from {sample.source_ip}",
                    sample
                )
        
        # Check for entropy spikes
        if len(self.entropy_history) >= 10:
            recent = self.entropy_history[-10:]
            avg = np.mean(recent[:-1])
            if recent[-1] > avg * 1.5 and recent[-1] > 7.0:
                self._trigger_alert(
                    "entropy_spike",
                    f"Sudden entropy spike: {recent[-1]:.2f} (avg: {avg:.2f})",
                    sample
                )
    
    def _trigger_alert(self, alert_type: str, description: str,
                      sample: EntropySample):
        """Trigger an entropy alert"""
        # Check for duplicate alerts (cooldown)
        alert_key = f"{alert_type}_{sample.source_ip}"
        for alert in self.alerts[-10:]:
            if alert.alert_type == alert_type and alert.source_ip == sample.source_ip:
                # Recent similar alert exists
                return
        
        alert = EntropyAlert(
            alert_type=alert_type,
            description=description,
            entropy_value=sample.entropy,
            threshold=self.ENCRYPTED_THRESHOLD,
            source_ip=sample.source_ip,
            dest_ip=sample.dest_ip,
            confidence=self._calculate_confidence(alert_type, sample)
        )
        
        self.alerts.append(alert)
        self.logger.warning(f"[ENTROPY] {alert_type}: {description}")
        
        # Notify callbacks
        self._notify_callbacks('entropy_alert', alert)
    
    def _calculate_confidence(self, alert_type: str,
                            sample: EntropySample) -> float:
        """Calculate confidence score for alert"""
        base_confidence = {
            "hidden_encrypted_channel": 0.85,
            "sustained_encrypted_traffic": 0.75,
            "entropy_spike": 0.65,
        }
        
        confidence = base_confidence.get(alert_type, 0.5)
        
        # Adjust based on entropy value
        if sample.entropy > 7.5:
            confidence = min(1.0, confidence + 0.1)
        
        return confidence
    
    def analyze_payload(self, payload: bytes) -> Dict:
        """
        Comprehensive payload analysis
        
        Args:
            payload: Raw payload bytes
            
        Returns:
            Analysis results dictionary
        """
        if not payload:
            return {"error": "Empty payload"}
        
        entropy = self.calculate_entropy(payload)
        chi_square = self.calculate_chi_square(payload)
        serial_corr = self.calculate_serial_correlation(payload)
        
        # Determine data type
        data_type = self._classify_data(entropy, chi_square, serial_corr)
        
        return {
            "entropy": entropy,
            "chi_square": chi_square,
            "serial_correlation": serial_corr,
            "data_type": data_type,
            "length": len(payload),
            "unique_bytes": len(set(payload)),
            "max_byte": max(payload),
            "min_byte": min(payload),
            "mean_byte": sum(payload) / len(payload),
        }
    
    def _classify_data(self, entropy: float, chi_square: float,
                      serial_corr: float) -> str:
        """Classify data type based on statistical measures"""
        if entropy < 3.0:
            return "plaintext"
        elif entropy < 4.5:
            return "structured_text"
        elif entropy < 6.0:
            return "binary_or_encoded"
        elif entropy < 7.0:
            return "possibly_encrypted"
        elif entropy < 7.5:
            return "encrypted"
        else:
            return "strongly_encrypted_or_compressed"
    
    def start_analysis(self, callback: Optional[Callable] = None) -> bool:
        """Start continuous entropy analysis"""
        if self.is_analyzing:
            return False
        
        self.is_analyzing = True
        self._stop_event.clear()
        
        if callback:
            self._callbacks.append(callback)
        
        self._analysis_thread = threading.Thread(target=self._analysis_loop)
        self._analysis_thread.start()
        
        self.logger.info("Started entropy analysis")
        return True
    
    def _analysis_loop(self):
        """Main analysis loop"""
        try:
            while not self._stop_event.is_set():
                # Periodic checks
                self._check_patterns()
                self._stop_event.wait(5.0)
        except Exception as e:
            self.logger.error(f"Entropy analysis error: {e}")
        finally:
            self.is_analyzing = False
    
    def _check_patterns(self):
        """Check for suspicious patterns in entropy data"""
        # Check for coordinated encrypted communication
        high_entropy_ips = [
            ip for ip, profile in self.ip_profiles.items()
            if profile['total_samples'] >= 5 and
            profile['avg_entropy'] > self.ENCRYPTED_THRESHOLD
        ]
        
        if len(high_entropy_ips) > 3:
            self.logger.warning(
                f"Multiple IPs with high entropy traffic: {len(high_entropy_ips)}"
            )
    
    def stop_analysis(self):
        """Stop entropy analysis"""
        self._stop_event.set()
        self.is_analyzing = False
        if self._analysis_thread:
            self._analysis_thread.join(timeout=5)
        self.logger.info("Stopped entropy analysis")
    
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
        """Get analysis statistics"""
        if not self.entropy_history:
            return {
                "total_samples": 0,
                "avg_entropy": 0,
                "encrypted_samples": 0,
            }
        
        return {
            "total_samples": len(self.samples),
            "avg_entropy": np.mean(self.entropy_history),
            "max_entropy": max(self.entropy_history),
            "min_entropy": min(self.entropy_history),
            "encrypted_samples": len([s for s in self.samples if s.is_encrypted]),
            "alerts_triggered": len(self.alerts),
            "monitored_ips": len(self.ip_profiles),
        }
    
    def export_results(self, format: str = 'json') -> str:
        """Export analysis results"""
        import json
        
        return json.dumps({
            "statistics": self.get_statistics(),
            "recent_alerts": [
                {
                    'type': a.alert_type,
                    'description': a.description,
                    'entropy': a.entropy_value,
                    'source_ip': a.source_ip,
                    'confidence': a.confidence,
                }
                for a in self.alerts[-20:]
            ],
        }, indent=2)