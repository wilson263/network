"""
NetworkSentinel - Configuration Manager
Handles application configuration and settings
"""

import os
import json
import yaml
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field, asdict
from datetime import datetime


@dataclass
class NetworkConfig:
    """Network-related configuration"""
    default_interface: str = ""
    scan_timeout: int = 2
    retry_count: int = 3
    arp_cache_timeout: int = 300
    max_concurrent_scans: int = 10


@dataclass
class SecurityConfig:
    """Security-related configuration"""
    require_root: bool = True
    log_all_actions: bool = True
    encrypt_logs: bool = False
    auto_kill_switch: bool = True
    kill_switch_threshold: int = 1000  # packets per second


@dataclass
class UIConfig:
    """UI-related configuration"""
    theme: str = "cyber-obsidian"
    language: str = "en"
    refresh_rate: int = 1000  # milliseconds
    show_notifications: bool = True
    animations_enabled: bool = True


@dataclass
class AICConfig:
    """AI/ML configuration"""
    anomaly_threshold: float = 2.0  # standard deviations
    entropy_threshold: float = 7.5  # bits per byte
    model_path: str = ""
    enable_deepfake_detection: bool = True
    enable_ddos_detection: bool = True


@dataclass
class SentinelConfig:
    """Main configuration class"""
    network: NetworkConfig = field(default_factory=NetworkConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    ui: UIConfig = field(default_factory=UIConfig)
    ai: AICConfig = field(default_factory=AICConfig)
    version: str = "1.0.0"
    last_updated: str = field(default_factory=lambda: datetime.now().isoformat())


class ConfigManager:
    """
    Manages application configuration
    Supports JSON and YAML formats
    """
    
    DEFAULT_CONFIG_PATH = os.path.join(
        os.path.expanduser("~"), 
        ".networksentinel", 
        "config"
    )
    
    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize configuration manager
        
        Args:
            config_path: Path to configuration file
        """
        self.config_path = config_path or self.DEFAULT_CONFIG_PATH
        self.config: SentinelConfig = SentinelConfig()
        self._load_config()
    
    def _ensure_config_dir(self):
        """Ensure configuration directory exists"""
        os.makedirs(os.path.dirname(self.config_path), exist_ok=True)
    
    def _load_config(self):
        """Load configuration from file"""
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, 'r') as f:
                    if self.config_path.endswith('.yaml') or self.config_path.endswith('.yml'):
                        data = yaml.safe_load(f)
                    else:
                        data = json.load(f)
                
                # Update config with loaded data
                self._apply_dict(data)
            except Exception as e:
                print(f"[Config] Error loading config: {e}")
                print("[Config] Using default configuration")
    
    def _apply_dict(self, data: Dict[str, Any]):
        """Apply dictionary values to config"""
        if 'network' in data:
            for key, value in data['network'].items():
                if hasattr(self.config.network, key):
                    setattr(self.config.network, key, value)
        
        if 'security' in data:
            for key, value in data['security'].items():
                if hasattr(self.config.security, key):
                    setattr(self.config.security, key, value)
        
        if 'ui' in data:
            for key, value in data['ui'].items():
                if hasattr(self.config.ui, key):
                    setattr(self.config.ui, key, value)
        
        if 'ai' in data:
            for key, value in data['ai'].items():
                if hasattr(self.config.ai, key):
                    setattr(self.config.ai, key, value)
        
        if 'version' in data:
            self.config.version = data['version']
    
    def save_config(self, path: Optional[str] = None):
        """
        Save current configuration to file
        
        Args:
            path: Optional path to save to (overrides default)
        """
        save_path = path or self.config_path
        self._ensure_config_dir()
        
        data = asdict(self.config)
        
        if save_path.endswith('.yaml') or save_path.endswith('.yml'):
            with open(save_path, 'w') as f:
                yaml.dump(data, f, default_flow_style=False)
        else:
            with open(save_path, 'w') as f:
                json.dump(data, f, indent=2)
    
    def get(self, section: str, key: str, default: Any = None) -> Any:
        """
        Get a configuration value
        
        Args:
            section: Config section (network, security, ui, ai)
            key: Configuration key
            default: Default value if not found
            
        Returns:
            Configuration value
        """
        section_obj = getattr(self.config, section, None)
        if section_obj and hasattr(section_obj, key):
            return getattr(section_obj, key)
        return default
    
    def set(self, section: str, key: str, value: Any):
        """
        Set a configuration value
        
        Args:
            section: Config section
            key: Configuration key
            value: Value to set
        """
        section_obj = getattr(self.config, section, None)
        if section_obj and hasattr(section_obj, key):
            setattr(section_obj, key, value)
    
    def reset_to_defaults(self):
        """Reset configuration to default values"""
        self.config = SentinelConfig()
    
    def export_config(self, path: str, format: str = 'json'):
        """
        Export configuration to a file
        
        Args:
            path: Export path
            format: Export format (json, yaml)
        """
        data = asdict(self.config)
        
        if format == 'yaml':
            with open(path, 'w') as f:
                yaml.dump(data, f, default_flow_style=False)
        else:
            with open(path, 'w') as f:
                json.dump(data, f, indent=2)
    
    def import_config(self, path: str):
        """
        Import configuration from a file
        
        Args:
            path: Import path
        """
        with open(path, 'r') as f:
            if path.endswith('.yaml') or path.endswith('.yml'):
                data = yaml.safe_load(f)
            else:
                data = json.load(f)
        
        self._apply_dict(data)
    
    def validate_config(self) -> List[str]:
        """
        Validate current configuration
        
        Returns:
            List of validation errors (empty if valid)
        """
        errors = []
        
        # Validate network config
        if self.config.network.scan_timeout < 1:
            errors.append("scan_timeout must be at least 1 second")
        if self.config.network.scan_timeout > 60:
            errors.append("scan_timeout must be at most 60 seconds")
        
        # Validate security config
        if self.config.security.kill_switch_threshold < 100:
            errors.append("kill_switch_threshold must be at least 100")
        
        # Validate UI config
        if self.config.ui.refresh_rate < 100:
            errors.append("refresh_rate must be at least 100ms")
        
        # Validate AI config
        if self.config.ai.anomaly_threshold < 0.5:
            errors.append("anomaly_threshold must be at least 0.5")
        if self.config.ai.entropy_threshold < 0 or self.config.ai.entropy_threshold > 8:
            errors.append("entropy_threshold must be between 0 and 8")
        
        return errors
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert config to dictionary"""
        return asdict(self.config)
    
    def __repr__(self) -> str:
        return f"ConfigManager(path={self.config_path})"


# Global config instance
_config: Optional[ConfigManager] = None


def get_config() -> ConfigManager:
    """Get or create global config instance"""
    global _config
    if _config is None:
        _config = ConfigManager()
    return _config