"""
NetworkSentinel - Logger Module
Comprehensive logging system with file and console output
"""

import logging
import os
import sys
from datetime import datetime
from typing import Optional, Dict, Any
from logging.handlers import RotatingFileHandler, TimedRotatingFileHandler


class SentinelLogger:
    """
    Advanced logging system for NetworkSentinel
    Provides colored console output and rotating file logs
    """
    
    # ANSI color codes for terminal output
    COLORS = {
        'DEBUG': '\033[36m',      # Cyan
        'INFO': '\033[32m',       # Green
        'WARNING': '\033[33m',    # Yellow
        'ERROR': '\033[31m',      # Red
        'CRITICAL': '\033[35m',   # Magenta
        'RESET': '\033[0m',       # Reset
        'BOLD': '\033[1m',        # Bold
    }
    
    def __init__(self, name: str = "NetworkSentinel", 
                 log_file: Optional[str] = None,
                 level: int = logging.DEBUG,
                 max_bytes: int = 10*1024*1024,  # 10MB
                 backup_count: int = 5):
        """
        Initialize the logger
        
        Args:
            name: Logger name
            log_file: Path to log file (None for console only)
            level: Logging level
            max_bytes: Max size before rotation
            backup_count: Number of backup files to keep
        """
        self.name = name
        self.level = level
        
        # Create logger
        self.logger = logging.getLogger(name)
        self.logger.setLevel(level)
        
        # Clear existing handlers
        self.logger.handlers.clear()
        
        # Create formatter
        self.formatter = logging.Formatter(
            '%(asctime)s | %(name)s | %(levelname)-8s | %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        # Console handler with colors
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(level)
        console_handler.setFormatter(self._ColorFormatter())
        self.logger.addHandler(console_handler)
        
        # File handler with rotation
        if log_file:
            os.makedirs(os.path.dirname(log_file), exist_ok=True)
            file_handler = RotatingFileHandler(
                log_file,
                maxBytes=max_bytes,
                backupCount=backup_count
            )
            file_handler.setLevel(level)
            file_handler.setFormatter(self.formatter)
            self.logger.addHandler(file_handler)
    
    class _ColorFormatter(logging.Formatter):
        """Custom formatter with colored output for console"""
        
        def format(self, record):
            color = SentinelLogger.COLORS.get(record.levelname, '')
            reset = SentinelLogger.COLORS['RESET']
            
            record.levelname = f"{color}{record.levelname}{reset}"
            return super().format(record)
    
    def debug(self, message: str, **kwargs):
        """Log debug message"""
        self.logger.debug(message, **kwargs)
    
    def info(self, message: str, **kwargs):
        """Log info message"""
        self.logger.info(message, **kwargs)
    
    def warning(self, message: str, **kwargs):
        """Log warning message"""
        self.logger.warning(message, **kwargs)
    
    def error(self, message: str, **kwargs):
        """Log error message"""
        self.logger.error(message, **kwargs)
    
    def critical(self, message: str, **kwargs):
        """Log critical message"""
        self.logger.critical(message, **kwargs)
    
    def exception(self, message: str, **kwargs):
        """Log exception"""
        self.logger.exception(message, **kwargs)
    
    def log_network_event(self, event_type: str, details: Dict[str, Any]):
        """
        Log a network-related event with structured data
        
        Args:
            event_type: Type of network event
            details: Event details dictionary
        """
        self.info(f"[{event_type}] {details}")
    
    def log_security_event(self, severity: str, event: str, 
                          source_ip: Optional[str] = None,
                          target_ip: Optional[str] = None):
        """
        Log a security-related event
        
        Args:
            severity: Event severity (low, medium, high, critical)
            event: Event description
            source_ip: Source IP if applicable
            target_ip: Target IP if applicable
        """
        location = ""
        if source_ip or target_ip:
            location = f" ({source_ip or '?'} -> {target_ip or '?'})"
        self.warning(f"[SECURITY] [{severity.upper()}] {event}{location}")
    
    def log_attack_simulation(self, attack_type: str, target: str, 
                             success: bool = True):
        """
        Log an attack simulation event
        
        Args:
            attack_type: Type of attack being simulated
            target: Target of the simulation
            success: Whether the simulation succeeded
        """
        status = "SUCCESS" if success else "FAILED"
        self.info(f"[SIMULATION] [{status}] {attack_type} on {target}")


# Module-level logger instance
_logger: Optional[SentinelLogger] = None


def get_logger(name: str = "NetworkSentinel") -> SentinelLogger:
    """
    Get or create the global logger instance
    
    Args:
        name: Logger name
        
    Returns:
        SentinelLogger instance
    """
    global _logger
    if _logger is None:
        log_dir = os.path.join(os.path.expanduser("~"), ".networksentinel", "logs")
        log_file = os.path.join(log_dir, f"sentinel_{datetime.now().strftime('%Y%m%d')}.log")
        _logger = SentinelLogger(name, log_file)
    return _logger


def log_event(level: str, message: str, **kwargs):
    """
    Quick logging function using global logger
    
    Args:
        level: Log level (debug, info, warning, error, critical)
        message: Log message
    """
    logger = get_logger()
    log_func = getattr(logger, level.lower(), logger.info)
    log_func(message, **kwargs)