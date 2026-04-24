"""
NetworkSentinel - Privilege Manager
Handles root/superuser privilege detection and elevation
"""

import os
import sys
import subprocess
import platform
from typing import Optional, Tuple, List


class PrivilegeManager:
    """
    Manages privilege detection and elevation for network operations
    that require root/admin access
    """
    
    def __init__(self):
        """Initialize privilege manager"""
        self.is_root: bool = False
        self.platform: str = platform.system()
        self._check_privileges()
    
    def _check_privileges(self):
        """Check if running with elevated privileges"""
        if self.platform == "Windows":
            try:
                import ctypes
                self.is_root = ctypes.windll.shell32.IsUserAnAdmin() != 0
            except Exception:
                self.is_root = False
        else:
            # Unix-like systems (Linux, macOS)
            self.is_root = os.getuid() == 0
    
    def is_elevated(self) -> bool:
        """
        Check if current process has elevated privileges
        
        Returns:
            True if running as root/admin
        """
        return self.is_root
    
    def elevate_privileges(self, password: Optional[str] = None) -> Tuple[bool, str]:
        """
        Attempt to elevate privileges
        
        Args:
            password: Optional password for sudo (not recommended to pass)
            
        Returns:
            Tuple of (success, message)
        """
        if self.is_root:
            return True, "Already running with elevated privileges"
        
        if self.platform == "Windows":
            return self._elevate_windows()
        else:
            return self._elevate_unix(password)
    
    def _elevate_windows(self) -> Tuple[bool, str]:
        """Elevate privileges on Windows"""
        try:
            import ctypes
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, " ".join(sys.argv), None, 1
            )
            return True, "Elevation requested (UAC prompt shown)"
        except Exception as e:
            return False, f"Failed to elevate: {e}"
    
    def _elevate_unix(self, password: Optional[str] = None) -> Tuple[bool, str]:
        """Elevate privileges on Unix-like systems"""
        try:
            # Check if sudo is available
            result = subprocess.run(
                ["sudo", "-n", "true"],
                capture_output=True
            )
            
            if result.returncode == 0:
                # Already have sudo access without password
                return True, "Sudo access available"
            
            if password:
                # Try with provided password (not recommended)
                cmd = f"echo '{password}' | sudo -S whoami"
                result = subprocess.run(
                    cmd,
                    shell=True,
                    capture_output=True
                )
                if result.returncode == 0:
                    return True, "Elevated with provided credentials"
            
            return False, "Password required for elevation. Please run with sudo."
            
        except Exception as e:
            return False, f"Elevation failed: {e}"
    
    def check_capabilities(self) -> dict:
        """
        Check what network capabilities are available
        
        Returns:
            Dictionary of capabilities
        """
        capabilities = {
            "arp_scan": False,
            "packet_sniff": False,
            "wifi_monitor": False,
            "bluetooth_scan": False,
            "raw_sockets": False,
            "interface_control": False,
        }
        
        if not self.is_root:
            # Some capabilities might work without root on some systems
            capabilities["bluetooth_scan"] = self._check_bluetooth_capability()
            return capabilities
        
        # With root, most capabilities should be available
        capabilities["arp_scan"] = True
        capabilities["packet_sniff"] = True
        capabilities["raw_sockets"] = True
        capabilities["interface_control"] = True
        
        # Check WiFi monitor mode capability
        capabilities["wifi_monitor"] = self._check_wifi_monitor()
        capabilities["bluetooth_scan"] = self._check_bluetooth_capability()
        
        return capabilities
    
    def _check_wifi_monitor(self) -> bool:
        """Check if WiFi monitor mode is available"""
        if self.platform == "Linux":
            try:
                result = subprocess.run(
                    ["iw", "dev"],
                    capture_output=True,
                    text=True
                )
                return result.returncode == 0
            except Exception:
                return False
        return False
    
    def _check_bluetooth_capability(self) -> bool:
        """Check if Bluetooth scanning is available"""
        try:
            if self.platform == "Linux":
                result = subprocess.run(
                    ["hciconfig", "-a"],
                    capture_output=True
                )
                return result.returncode == 0
            elif self.platform == "Darwin":
                return True  # macOS generally has Bluetooth support
            return False
        except Exception:
            return False
    
    def get_security_context(self) -> dict:
        """
        Get current security context information
        
        Returns:
            Dictionary with security context info
        """
        context = {
            "platform": self.platform,
            "is_root": self.is_root,
            "user": os.getenv("USER", "unknown"),
            "uid": os.getuid(),
            "euid": os.geteuid(),
            "gid": os.getgid(),
            "egid": os.getegid(),
        }
        
        if self.platform == "Linux":
            try:
                # Try to get SELinux context
                result = subprocess.run(
                    ["getenforce"],
                    capture_output=True,
                    text=True
                )
                if result.returncode == 0:
                    context["selinux"] = result.stdout.strip()
            except Exception:
                pass
        
        return context
    
    def require_elevation(self, feature: str = "network operations") -> bool:
        """
        Check and warn if elevation is required for a feature
        
        Args:
            feature: Name of the feature requiring elevation
            
        Returns:
            True if elevated, False otherwise
        """
        if not self.is_root:
            print(f"[Privilege] WARNING: {feature} requires elevated privileges.")
            print("[Privilege] Please run with sudo or as administrator.")
            return False
        return True
    
    @staticmethod
    def get_sudo_command() -> str:
        """
        Get the command to re-run with sudo
        
        Returns:
            Command string to elevate privileges
        """
        if platform.system() == "Windows":
            return "Run as Administrator"
        return f"sudo {sys.executable} {' '.join(sys.argv)}"