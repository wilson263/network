"""
NetworkSentinel - OSINT Leak Checker
Integration with breach databases to check if network credentials have been leaked
"""

import hashlib
import threading
import time
import json
import re
from typing import Dict, List, Optional, Callable, Tuple
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from collections import defaultdict

import requests

from ..core.logger import get_logger


@dataclass
class BreachResult:
    """Result from breach database check"""
    email: str
    is_breached: bool
    breach_count: int = 0
    breaches: List[Dict] = field(default_factory=list)
    paste_count: int = 0
    pastes: List[Dict] = field(default_factory=list)
    checked_at: datetime = field(default_factory=datetime.now)


@dataclass
class PasswordResult:
    """Result from password breach check"""
    password_hash: str
    is_breached: bool
    breach_count: int = 0
    checked_at: datetime = field(default_factory=datetime.now)


@dataclass
class CredentialAlert:
    """Alert for compromised credentials"""
    credential_type: str  # email, password, ip, domain
    value: str
    risk_level: str  # low, medium, high, critical
    description: str
    details: Dict = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.now)


class OSINTChecker:
    """
    OSINT Leak Checker
    Checks credentials against known breach databases
    
    Uses HaveIBeenPwned API and other OSINT sources
    """
    
    # HaveIBeenPwned API endpoint
    HIBP_API_URL = "https://haveibeenpwned.com/api/v3"
    
    # Passwords API (k-anonymity)
    PWNED_PASSWORDS_URL = "https://api.pwnedpasswords.com/range/"
    
    # Risk indicators
    RISK_INDICATORS = {
        "dark_web": "Credentials found on dark web marketplaces",
        "paste_site": "Credentials pasted on public paste sites",
        "data_breach": "Credentials in known data breach",
        "credential_stuffing": "Credentials used in credential stuffing attacks",
        "phishing": "Credentials harvested via phishing",
    }
    
    def __init__(self, hibp_api_key: Optional[str] = None):
        """
        Initialize OSINT checker
        
        Args:
            hibp_api_key: HaveIBeenPwned API key (optional but recommended)
        """
        self.logger = get_logger()
        self.api_key = hibp_api_key
        
        # Headers for API requests
        self.headers = {
            "User-Agent": "NetworkSentinel/1.0",
            "hibp-api-key": self.api_key if self.api_key else "",
        }
        
        # Cache for results (to avoid repeated lookups)
        self.cache: Dict[str, Dict] = {}
        self.cache_ttl = timedelta(hours=24)
        
        # Results storage
        self.results: List[BreachResult] = []
        self.password_results: List[PasswordResult] = []
        self.alerts: List[CredentialAlert] = []
        
        # Monitoring state
        self.is_monitoring: bool = False
        self._stop_event = threading.Event()
        self._monitor_thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable] = []
        
        # Credentials to monitor
        self.monitored_emails: List[str] = []
        self.monitored_domains: List[str] = []
        self.monitored_ips: List[str] = []
        
        self.logger.info("OSINT Checker initialized")
    
    def check_email(self, email: str) -> Optional[BreachResult]:
        """
        Check if an email has been involved in a data breach
        
        Args:
            email: Email address to check
            
        Returns:
            BreachResult if found, None on error
        """
        if not self._is_valid_email(email):
            self.logger.error(f"Invalid email format: {email}")
            return None
        
        # Check cache
        cache_key = f"email:{email}"
        if cache_key in self.cache:
            cached = self.cache[cache_key]
            if datetime.now() - cached['checked_at'] < self.cache_ttl:
                return cached['result']
        
        try:
            # Use HIBP API
            url = f"{self.HIBP_API_URL}/breachedaccount/{email}"
            params = {"truncateResponse": "false"}
            
            response = requests.get(url, headers=self.headers, params=params, timeout=10)
            
            if response.status_code == 200:
                breaches = response.json()
                result = BreachResult(
                    email=email,
                    is_breached=True,
                    breach_count=len(breaches),
                    breaches=[
                        {
                            "name": b.get("Name", ""),
                            "date": b.get("BreachDate", ""),
                            "description": b.get("Description", ""),
                            "data_classes": b.get("DataClasses", []),
                        }
                        for b in breaches
                    ]
                )
            elif response.status_code == 404:
                result = BreachResult(
                    email=email,
                    is_breached=False,
                    breach_count=0
                )
            else:
                self.logger.warning(f"HIBP API error: {response.status_code}")
                return None
            
            # Cache result
            self.cache[cache_key] = {
                'result': result,
                'checked_at': datetime.now()
            }
            
            self.results.append(result)
            
            # Generate alert if breached
            if result.is_breached:
                self._generate_breach_alert(result)
            
            return result
            
        except Exception as e:
            self.logger.error(f"Error checking email {email}: {e}")
            return None
    
    def check_password(self, password: str) -> Optional[PasswordResult]:
        """
        Check if a password has been exposed in breaches
        
        Uses k-anonymity model - only first 5 chars of SHA1 hash sent
        
        Args:
            password: Password to check (will be hashed locally)
            
        Returns:
            PasswordResult if found
        """
        # Hash password with SHA1
        sha1_hash = hashlib.sha1(password.encode()).hexdigest().upper()
        prefix = sha1_hash[:5]
        suffix = sha1_hash[5:]
        
        try:
            # Query Pwned Passwords API
            response = requests.get(
                f"{self.PWNED_PASSWORDS_URL}{prefix}",
                timeout=10
            )
            
            if response.status_code == 200:
                # Parse response (format: HASH_SUFFIX:count)
                for line in response.text.splitlines():
                    parts = line.split(":")
                    if len(parts) == 2:
                        hash_suffix, count = parts[0], int(parts[1])
                        if hash_suffix == suffix:
                            result = PasswordResult(
                                password_hash=sha1_hash,
                                is_breached=True,
                                breach_count=count
                            )
                            self.password_results.append(result)
                            
                            if count > 1000:
                                self._generate_password_alert(sha1_hash, count)
                            
                            return result
                
                # Not found
                result = PasswordResult(
                    password_hash=sha1_hash,
                    is_breached=False,
                    breach_count=0
                )
                self.password_results.append(result)
                return result
            
            return None
            
        except Exception as e:
            self.logger.error(f"Error checking password: {e}")
            return None
    
    def check_domain(self, domain: str) -> Dict:
        """
        Check for breaches associated with a domain
        
        Args:
            domain: Domain to check
            
        Returns:
            Dictionary with breach information
        """
        try:
            url = f"{self.HIBP_API_URL}/breachedaccount/@{domain}"
            response = requests.get(url, headers=self.headers, timeout=10)
            
            if response.status_code == 200:
                breaches = response.json()
                return {
                    "domain": domain,
                    "breach_count": len(breaches),
                    "breaches": [
                        {
                            "name": b.get("Name", ""),
                            "date": b.get("BreachDate", ""),
                            "accounts": b.get("AccountCount", 0),
                        }
                        for b in breaches
                    ]
                }
            
            return {"domain": domain, "breach_count": 0, "breaches": []}
            
        except Exception as e:
            self.logger.error(f"Error checking domain {domain}: {e}")
            return {"domain": domain, "error": str(e)}
    
    def check_ip_reputation(self, ip: str) -> Dict:
        """
        Check IP reputation using various sources
        
        Args:
            ip: IP address to check
            
        Returns:
            Reputation information
        """
        result = {
            "ip": ip,
            "is_malicious": False,
            "threat_types": [],
            "sources": []
        }
        
        # Check against known blocklists (simplified)
        blocklists = [
            ("Spamhaus", "https://check.spamhaus.org/api/v2/ip/{ip}"),
        ]
        
        for name, url_template in blocklists:
            try:
                url = url_template.format(ip=ip)
                response = requests.get(url, timeout=5)
                if response.status_code == 200:
                    data = response.json()
                    if data.get("in_blocklist", False):
                        result["is_malicious"] = True
                        result["threat_types"].append(data.get("type", "unknown"))
                        result["sources"].append(name)
            except Exception:
                continue
        
        return result
    
    def add_email_to_monitor(self, email: str):
        """Add email to monitoring list"""
        if email not in self.monitored_emails:
            self.monitored_emails.append(email)
    
    def add_domain_to_monitor(self, domain: str):
        """Add domain to monitoring list"""
        if domain not in self.monitored_domains:
            self.monitored_domains.append(domain)
    
    def add_ip_to_monitor(self, ip: str):
        """Add IP to monitoring list"""
        if ip not in self.monitored_ips:
            self.monitored_ips.append(ip)
    
    def start_monitoring(self, interval: int = 3600,
                        callback: Optional[Callable] = None) -> bool:
        """
        Start monitoring credentials
        
        Args:
            interval: Check interval in seconds
            callback: Callback for alerts
            
        Returns:
            True if started
        """
        if self.is_monitoring:
            return False
        
        self.is_monitoring = True
        self._stop_event.clear()
        
        if callback:
            self._callbacks.append(callback)
        
        self._monitor_thread = threading.Thread(
            target=self._monitor_loop,
            args=(interval,)
        )
        self._monitor_thread.start()
        
        self.logger.info("Started OSINT monitoring")
        return True
    
    def _monitor_loop(self, interval: int):
        """Monitoring loop"""
        try:
            while not self._stop_event.is_set():
                # Check monitored emails
                for email in self.monitored_emails:
                    if self._stop_event.is_set():
                        break
                    self.check_email(email)
                
                # Check monitored domains
                for domain in self.monitored_domains:
                    if self._stop_event.is_set():
                        break
                    self.check_domain(domain)
                
                # Wait for next check
                self._stop_event.wait(interval)
            
        except Exception as e:
            self.logger.error(f"OSINT monitoring error: {e}")
        finally:
            self.is_monitoring = False
    
    def stop_monitoring(self):
        """Stop monitoring"""
        self._stop_event.set()
        self.is_monitoring = False
        if self._monitor_thread:
            self._monitor_thread.join(timeout=5)
        self.logger.info("Stopped OSINT monitoring")
    
    def _generate_breach_alert(self, result: BreachResult):
        """Generate alert for breached email"""
        risk_level = "medium"
        if result.breach_count > 5:
            risk_level = "high"
        if result.breach_count > 10:
            risk_level = "critical"
        
        # Check for sensitive data classes
        sensitive_classes = ["passwords", "credit cards", "ssn", "phone numbers"]
        for breach in result.breaches:
            if any(c.lower() in [s.lower() for s in breach.get("data_classes", [])]
                  for c in sensitive_classes):
                risk_level = "critical"
                break
        
        alert = CredentialAlert(
            credential_type="email",
            value=result.email,
            risk_level=risk_level,
            description=f"Email found in {result.breach_count} breaches",
            details={
                "breach_count": result.breach_count,
                "breaches": [b["name"] for b in result.breaches[:5]],
            }
        )
        
        self.alerts.append(alert)
        self._notify_callbacks('credential_alert', alert)
    
    def _generate_password_alert(self, password_hash: str, count: int):
        """Generate alert for breached password"""
        risk_level = "high" if count > 1000 else "medium"
        
        alert = CredentialAlert(
            credential_type="password",
            value=password_hash[:10] + "...",  # Partial hash
            risk_level=risk_level,
            description=f"Password found in {count} breaches",
            details={"breach_count": count}
        )
        
        self.alerts.append(alert)
        self._notify_callbacks('credential_alert', alert)
    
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
    
    def _is_valid_email(self, email: str) -> bool:
        """Validate email format"""
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return bool(re.match(pattern, email))
    
    def get_statistics(self) -> dict:
        """Get OSINT statistics"""
        return {
            "emails_checked": len(self.results),
            "breached_emails": len([r for r in self.results if r.is_breached]),
            "passwords_checked": len(self.password_results),
            "breached_passwords": len([r for r in self.password_results if r.is_breached]),
            "alerts_generated": len(self.alerts),
            "monitored_emails": len(self.monitored_emails),
            "monitored_domains": len(self.monitored_domains),
            "is_monitoring": self.is_monitoring,
        }
    
    def export_results(self, format: str = 'json') -> str:
        """Export OSINT results"""
        return json.dumps({
            "statistics": self.get_statistics(),
            "breach_results": [
                {
                    "email": r.email,
                    "is_breached": r.is_breached,
                    "breach_count": r.breach_count,
                    "breaches": r.breaches[:3],  # Limit for export
                }
                for r in self.results
            ],
            "alerts": [
                {
                    "type": a.credential_type,
                    "value": a.value,
                    "risk": a.risk_level,
                    "description": a.description,
                }
                for a in self.alerts[-20:]
            ],
        }, indent=2)