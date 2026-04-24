"""
NetworkSentinel - Deepfake Audio Integrity
Real-time frequency analysis to detect AI-synthesized voices in calls
"""

import threading
import numpy as np
from typing import Dict, List, Optional, Callable, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from collections import deque

from ..core.logger import get_logger


@dataclass
class AudioFrame:
    """Single audio frame for analysis"""
    timestamp: datetime
    samples: np.ndarray
    sample_rate: int
    duration: float


@dataclass
class AnalysisResult:
    """Result from deepfake analysis"""
    timestamp: datetime
    is_synthetic: bool
    confidence: float
    indicators: Dict[str, float] = field(default_factory=dict)
    spectral_features: Dict[str, float] = field(default_factory=dict)
    warning_level: str = "none"  # none, low, medium, high


class DeepfakeDetector:
    """
    Deepfake Audio Integrity Detector
    Analyzes audio for signs of AI synthesis using spectral analysis
    
    Note: This is a simplified implementation. Production systems would use
    trained ML models for more accurate detection.
    """
    
    # Detection thresholds
    SYNTHETIC_THRESHOLD = 0.7  # Confidence threshold for synthetic detection
    
    # Audio characteristics
    TYPICAL_SPEECH_FREQ_RANGE = (85, 255)  # Hz (fundamental frequency)
    TYPICAL_SAMPLE_RATES = [8000, 16000, 22050, 44100, 48000]
    
    def __init__(self, sample_rate: int = 16000, 
                 frame_duration: float = 0.1):
        """
        Initialize deepfake detector
        
        Args:
            sample_rate: Audio sample rate in Hz
            frame_duration: Analysis frame duration in seconds
        """
        self.logger = get_logger()
        self.sample_rate = sample_rate
        self.frame_duration = frame_duration
        self.frame_size = int(sample_rate * frame_duration)
        
        # Analysis state
        self.is_analyzing: bool = False
        self._stop_event = threading.Event()
        self._analysis_thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable] = []
        
        # Results storage
        self.results: List[AnalysisResult] = []
        self.alerts: List[AnalysisResult] = []
        
        # Audio history for pattern analysis
        self.frame_history: deque = deque(maxlen=100)
        
        # Detection metrics
        self.total_frames_analyzed: int = 0
        self.synthetic_frames_detected: int = 0
        
        self.logger.info("Deepfake Audio Detector initialized")
    
    def analyze_frame(self, audio_data: np.ndarray,
                     sample_rate: Optional[int] = None) -> AnalysisResult:
        """
        Analyze a single audio frame for deepfake indicators
        
        Args:
            audio_data: Audio samples as numpy array
            sample_rate: Sample rate (uses default if not provided)
            
        Returns:
            AnalysisResult with detection findings
        """
        if sample_rate is None:
            sample_rate = self.sample_rate
        
        # Ensure we have enough samples
        if len(audio_data) < self.frame_size:
            return self._create_negative_result("Insufficient samples")
        
        # Extract features
        spectral_features = self._extract_spectral_features(audio_data, sample_rate)
        
        # Analyze for synthetic indicators
        indicators = self._analyze_synthetic_indicators(audio_data, spectral_features)
        
        # Calculate overall confidence
        confidence = self._calculate_synthetic_confidence(indicators)
        
        # Determine if synthetic
        is_synthetic = confidence >= self.SYNTHETIC_THRESHOLD
        
        # Determine warning level
        if confidence >= 0.9:
            warning_level = "high"
        elif confidence >= 0.8:
            warning_level = "medium"
        elif confidence >= self.SYNTHETIC_THRESHOLD:
            warning_level = "low"
        else:
            warning_level = "none"
        
        # Create result
        result = AnalysisResult(
            timestamp=datetime.now(),
            is_synthetic=is_synthetic,
            confidence=confidence,
            indicators=indicators,
            spectral_features=spectral_features,
            warning_level=warning_level
        )
        
        # Update statistics
        self.total_frames_analyzed += 1
        if is_synthetic:
            self.synthetic_frames_detected += 1
        
        # Store in history
        self.frame_history.append(result)
        self.results.append(result)
        
        # Generate alert if synthetic
        if is_synthetic:
            self.alerts.append(result)
            self._notify_callbacks('synthetic_detected', result)
        
        return result
    
    def _extract_spectral_features(self, audio: np.ndarray,
                                  sr: int) -> Dict[str, float]:
        """Extract spectral features from audio"""
        features = {}
        
        try:
            # Simple FFT analysis
            fft_size = min(2048, len(audio))
            fft_data = np.fft.rfft(audio[:fft_size] * np.hanning(fft_size))
            magnitude = np.abs(fft_data)
            phase = np.angle(fft_data)
            
            # Frequency bins
            freqs = np.fft.rfftfreq(fft_size, 1.0 / sr)
            
            # Basic spectral features
            features['spectral_centroid'] = float(np.sum(freqs * magnitude) / np.sum(magnitude))
            features['spectral_rolloff'] = float(self._spectral_rolloff(magnitude, freqs))
            features['spectral_flatness'] = float(self._spectral_flatness(magnitude))
            features['spectral_entropy'] = float(self._spectral_entropy(magnitude))
            features['zero_crossing_rate'] = float(self._zero_crossing_rate(audio))
            
            # Harmonic analysis
            features['fundamental_frequency'] = float(self._estimate_pitch(audio, sr))
            features['harmonic_to_noise_ratio'] = float(self._harmonic_to_noise_ratio(audio, sr))
            
            # Statistical features
            features['rms_energy'] = float(np.sqrt(np.mean(audio ** 2)))
            features['peak_amplitude'] = float(np.max(np.abs(audio)))
            features['dynamic_range'] = float(np.max(audio) - np.min(audio))
            
        except Exception as e:
            self.logger.debug(f"Error extracting features: {e}")
        
        return features
    
    def _spectral_rolloff(self, magnitude: np.ndarray,
                         freqs: np.ndarray,
                         rolloff_percent: float = 0.85) -> float:
        """Calculate spectral rolloff frequency"""
        total_energy = np.sum(magnitude)
        if total_energy == 0:
            return 0.0
        
        cumsum = np.cumsum(magnitude)
        rolloff_idx = np.searchsorted(cumsum, rolloff_percent * total_energy)
        
        if rolloff_idx < len(freqs):
            return float(freqs[rolloff_idx])
        return float(freqs[-1])
    
    def _spectral_flatness(self, magnitude: np.ndarray) -> float:
        """Calculate spectral flatness (Wiener entropy)"""
        # Avoid log(0)
        magnitude = magnitude + 1e-10
        geometric_mean = np.exp(np.mean(np.log(magnitude)))
        arithmetic_mean = np.mean(magnitude)
        
        if arithmetic_mean == 0:
            return 0.0
        
        return float(geometric_mean / arithmetic_mean)
    
    def _spectral_entropy(self, magnitude: np.ndarray) -> float:
        """Calculate spectral entropy"""
        # Normalize to probability distribution
        magnitude = np.abs(magnitude) + 1e-10
        prob = magnitude / np.sum(magnitude)
        
        # Calculate entropy
        entropy = -np.sum(prob * np.log2(prob))
        
        # Normalize by maximum entropy
        max_entropy = np.log2(len(prob))
        if max_entropy == 0:
            return 0.0
        
        return float(entropy / max_entropy)
    
    def _zero_crossing_rate(self, audio: np.ndarray) -> float:
        """Calculate zero crossing rate"""
        if len(audio) < 2:
            return 0.0
        
        crossings = np.sum(np.diff(np.sign(audio)) != 0)
        return float(crossings / (len(audio) - 1))
    
    def _estimate_pitch(self, audio: np.ndarray, sr: int) -> float:
        """Estimate fundamental frequency using autocorrelation"""
        if len(audio) < sr * 0.01:  # Need at least 10ms
            return 0.0
        
        # Simple autocorrelation method
        frame = audio[:int(sr * 0.05)]  # 50ms frame
        autocorr = np.correlate(frame, frame, mode='full')
        autocorr = autocorr[len(autocorr)//2:]  # Keep positive lags
        
        # Skip the zero lag
        autocorr[0] = 0
        
        # Find the first peak
        if len(autocorr) < 2:
            return 0.0
        
        peak_idx = np.argmax(autocorr[1:]) + 1
        
        if peak_idx > 0:
            return float(sr / peak_idx)
        return 0.0
    
    def _harmonic_to_noise_ratio(self, audio: np.ndarray, sr: int) -> float:
        """Calculate harmonic-to-noise ratio"""
        pitch = self._estimate_pitch(audio, sr)
        if pitch <= 0:
            return 0.0
        
        period = int(sr / pitch)
        if period < 2 or period > len(audio) // 2:
            return 0.0
        
        # Calculate harmonics energy vs noise energy
        num_periods = len(audio) // period
        if num_periods < 2:
            return 0.0
        
        harmonic_energy = 0.0
        noise_energy = 0.0
        
        for i in range(num_periods * period):
            harmonic_energy += audio[i] ** 2
        
        # Simple noise estimation
        noise_energy = np.var(audio[:num_periods * period])
        
        if noise_energy == 0:
            return float('inf')
        
        return float(10 * np.log10(harmonic_energy / (noise_energy * len(audio[:num_periods * period]))))
    
    def _analyze_synthetic_indicators(self, audio: np.ndarray,
                                      features: Dict[str, float]) -> Dict[str, float]:
        """Analyze audio for synthetic speech indicators"""
        indicators = {}
        
        # Indicator 1: Unusually high spectral flatness
        # Synthetic speech often has flatter spectrum
        spectral_flatness = features.get('spectral_flatness', 0)
        indicators['high_spectral_flatness'] = min(1.0, spectral_flatness * 3)
        
        # Indicator 2: Abnormal zero crossing rate
        zcr = features.get('zero_crossing_rate', 0)
        # Normal speech ZCR is typically 0.05-0.15
        if 0.05 <= zcr <= 0.15:
            indicators['abnormal_zcr'] = 0.0
        else:
            indicators['abnormal_zcr'] = min(1.0, abs(zcr - 0.1) * 10)
        
        # Indicator 3: Unnatural pitch stability
        # Synthetic speech often has unnaturally stable pitch
        if len(self.frame_history) >= 5:
            recent_pitches = [r.spectral_features.get('fundamental_frequency', 0)
                           for r in list(self.frame_history)[-5:]]
            recent_pitches = [p for p in recent_pitches if p > 0]
            if len(recent_pitches) >= 3:
                pitch_std = np.std(recent_pitches)
                pitch_mean = np.mean(recent_pitches)
                if pitch_mean > 0:
                    cv = pitch_std / pitch_mean  # Coefficient of variation
                    # Natural speech has CV > 0.1 typically
                    indicators['unnatural_pitch_stability'] = max(0, 1.0 - cv * 5)
        
        # Indicator 4: Spectral entropy analysis
        entropy = features.get('spectral_entropy', 0)
        # Synthetic speech often has lower entropy
        indicators['low_spectral_entropy'] = max(0, 1.0 - entropy)
        
        # Indicator 5: Harmonic-to-noise ratio
        hnr = features.get('harmonic_to_noise_ratio', 0)
        # Very high HNR can indicate synthetic speech
        if hnr > 0:
            indicators['abnormal_hnr'] = min(1.0, max(0, (hnr - 10) / 20))
        
        # Indicator 6: Check for artifacts at specific frequencies
        # Many TTS systems have artifacts at certain frequency bands
        if 'spectral_centroid' in features:
            centroid = features['spectral_centroid']
            # Unusual centroid values
            if centroid > 3000 or centroid < 200:
                indicators['unusual_spectral_centroid'] = 0.8
            else:
                indicators['unusual_spectral_centroid'] = 0.0
        
        return indicators
    
    def _calculate_synthetic_confidence(self,
                                       indicators: Dict[str, float]) -> float:
        """Calculate overall confidence of synthetic detection"""
        if not indicators:
            return 0.0
        
        # Weight different indicators
        weights = {
            'high_spectral_flatness': 0.2,
            'abnormal_zcr': 0.15,
            'unnatural_pitch_stability': 0.2,
            'low_spectral_entropy': 0.15,
            'abnormal_hnr': 0.15,
            'unusual_spectral_centroid': 0.15,
        }
        
        weighted_sum = 0.0
        total_weight = 0.0
        
        for indicator, value in indicators.items():
            weight = weights.get(indicator, 0.1)
            weighted_sum += value * weight
            total_weight += weight
        
        if total_weight == 0:
            return 0.0
        
        return min(1.0, weighted_sum / total_weight)
    
    def _create_negative_result(self, reason: str) -> AnalysisResult:
        """Create a negative analysis result"""
        return AnalysisResult(
            timestamp=datetime.now(),
            is_synthetic=False,
            confidence=0.0,
            indicators={},
            spectral_features={},
            warning_level="none"
        )
    
    def start_analysis(self, callback: Optional[Callable] = None) -> bool:
        """Start continuous audio analysis"""
        if self.is_analyzing:
            return False
        
        self.is_analyzing = True
        self._stop_event.clear()
        
        if callback:
            self._callbacks.append(callback)
        
        self._analysis_thread = threading.Thread(target=self._analysis_loop)
        self._analysis_thread.start()
        
        self.logger.info("Started deepfake audio analysis")
        return True
    
    def _analysis_loop(self):
        """Main analysis loop (for continuous monitoring)"""
        try:
            while not self._stop_event.is_set():
                # Periodic checks and cleanup
                self._cleanup_old_results()
                self._stop_event.wait(10.0)
        except Exception as e:
            self.logger.error(f"Deepfake analysis error: {e}")
        finally:
            self.is_analyzing = False
    
    def _cleanup_old_results(self):
        """Clean up old results to save memory"""
        # Keep only recent results
        cutoff = datetime.now() - self.frame_history.maxlen * self.frame_duration * 10
        self.results = [r for r in self.results if r.timestamp > cutoff]
    
    def stop_analysis(self):
        """Stop audio analysis"""
        self._stop_event.set()
        self.is_analyzing = False
        if self._analysis_thread:
            self._analysis_thread.join(timeout=5)
        self.logger.info("Stopped deepfake audio analysis")
    
    def add_callback(self, callback: Callable):
        """Add callback for detection events"""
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
        return {
            "total_frames_analyzed": self.total_frames_analyzed,
            "synthetic_frames_detected": self.synthetic_frames_detected,
            "detection_rate": (self.synthetic_frames_detected / self.total_frames_analyzed 
                             if self.total_frames_analyzed > 0 else 0),
            "recent_alerts": len(self.alerts[-10:]),
            "is_analyzing": self.is_analyzing,
        }
    
    def export_results(self, format: str = 'json') -> str:
        """Export analysis results"""
        import json
        
        return json.dumps({
            "statistics": self.get_statistics(),
            "recent_results": [
                {
                    'timestamp': r.timestamp.isoformat(),
                    'is_synthetic': r.is_synthetic,
                    'confidence': r.confidence,
                    'warning_level': r.warning_level,
                    'indicators': r.indicators,
                }
                for r in self.results[-50:]
            ],
        }, indent=2)