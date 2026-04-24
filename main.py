#!/usr/bin/env python3
"""
NetworkSentinel - Advanced Networking Security Application
College Major Project

Main entry point for the application
"""

import sys
import os
import argparse
import json
from typing import Optional

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.core.logger import get_logger, SentinelLoggerpip
from src.core.privilege import PrivilegeManager
from src.core.config import ConfigManager, get_config
from src.core.engine import NetworkEngine

from src.recon import NetworkScanner, BLESentinel, SSIDDecloaker, RSSIHeatmapper
from src.tactical import StressTester, BeaconFlood, ChannelHopper, MITMSimulator
from src.intelligence import AnomalyEngine, EntropyAnalyzer, OSINTChecker, DeepfakeDetector
from src.identity import PQCAuditor, KillSwitch


class NetworkSentinelApp:
    """Main application class for NetworkSentinel"""
    
    def __init__(self, interface: Optional[str] = None, 
                 config_path: Optional[str] = None):
        """
        Initialize NetworkSentinel
        
        Args:
            interface: Network interface to use
            config_path: Path to configuration file
        """
        self.logger = get_logger("NetworkSentinel")
        self.config = ConfigManager(config_path)
        self.privilege = PrivilegeManager()
        
        # Network interface
        self.interface = interface or self.config.get("network", "default_interface")
        
        # Initialize all modules
        self._init_modules()
        
        self.logger.info("NetworkSentinel initialized")
    
    def _init_modules(self):
        """Initialize all security modules"""
        # Recon modules
        self.network_scanner = NetworkScanner(self.interface)
        self.ble_sentinel = BLESentinel()
        self.ssid_decloaker = SSIDDecloaker(self.interface)
        self.rssi_heatmapper = RSSIHeatmapper(self.interface)
        
        # Tactical modules
        self.stress_tester = StressTester(self.interface)
        self.beacon_flood = BeaconFlood(self.interface)
        self.channel_hopper = ChannelHopper(self.interface)
        self.mitm_simulator = MITMSimulator(self.interface)
        
        # Intelligence modules
        self.anomaly_engine = AnomalyEngine()
        self.entropy_analyzer = EntropyAnalyzer()
        self.osint_checker = OSINTChecker()
        self.deepfake_detector = DeepfakeDetector()
        
        # Identity modules
        self.pqc_auditor = PQCAuditor()
        self.kill_switch = KillSwitch()
        
        # Core network engine
        self.network_engine = NetworkEngine(self.interface)
    
    def run_network_scan(self, target_range: Optional[str] = None):
        """Run a network scan"""
        self.logger.info("Starting network scan...")
        
        if not self.privilege.require_elevation("network scanning"):
            self.logger.warning("Running without elevated privileges - limited functionality")
        
        devices = self.network_scanner.arp_scan(target_range)
        
        print("\n" + "="*60)
        print("NETWORK SCAN RESULTS")
        print("="*60)
        print(f"{'IP Address':15} {'MAC Address':17} {'Vendor':25}")
        print("-"*60)
        
        for device in sorted(devices.values(), key=lambda d: d.ip):
            print(f"{device.ip:15} {device.mac:17} {device.vendor:25}")
        
        print("-"*60)
        print(f"Total devices found: {len(devices)}")
        
        return devices
    
    def run_full_audit(self):
        """Run a full security audit"""
        self.logger.info("Starting full security audit...")
        
        results = {
            "network_scan": {},
            "anomaly_detection": {},
            "pqc_audit": {},
            "osint_check": {},
        }
        
        # Network scan
        self.logger.info("Phase 1: Network Discovery")
        devices = self.run_network_scan()
        results["network_scan"] = {
            "device_count": len(devices),
            "devices": [
                {"ip": d.ip, "mac": d.mac, "vendor": d.vendor}
                for d in devices.values()
            ]
        }
        
        # Start anomaly monitoring
        self.logger.info("Phase 2: Anomaly Detection")
        self.anomaly_engine.start_monitoring()
        
        # PQC Audit
        self.logger.info("Phase 3: PQC Compliance Check")
        if devices:
            for device in list(devices.values())[:5]:  # Check first 5 devices
                result = self.pqc_auditor.audit_host(device.ip, 443)
                results["pqc_audit"][device.ip] = {
                    "supports_pqc": result.supports_pqc,
                    "compliance_score": result.compliance_score,
                    "quantum_resistance": result.quantum_resistance,
                }
        
        # Get anomaly stats
        results["anomaly_detection"] = self.anomaly_engine.get_statistics()
        self.anomaly_engine.stop_monitoring()
        
        return results
    
    def activate_kill_switch(self):
        """Activate emergency kill switch"""
        self.logger.warning("KILL SWITCH ACTIVATED")
        return self.kill_switch.activate(trigger='manual')
    
    def get_status(self) -> dict:
        """Get overall system status"""
        return {
            "version": "1.0.0",
            "interface": self.interface,
            "is_root": self.privilege.is_elevated(),
            "modules": {
                "network_scanner": "ready",
                "ble_sentinel": "ready",
                "ssid_decloaker": "ready",
                "stress_tester": "ready",
                "beacon_flood": "ready",
                "anomaly_engine": "ready",
                "entropy_analyzer": "ready",
                "osint_checker": "ready",
                "pqc_auditor": "ready",
                "kill_switch": "ready",
            },
            "statistics": {
                "network_devices": len(self.network_scanner.hosts),
                "alerts": len(self.anomaly_engine.alerts),
                "pqc_audits": len(self.pqc_auditor.results),
            }
        }


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description="NetworkSentinel - Advanced Networking Security Application",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s scan                    Run network scan
  %(prog)s audit                   Run full security audit
  %(prog)s killswitch              Activate emergency kill switch
  %(prog)s status                  Show system status
        """
    )
    
    parser.add_argument("command", nargs="?", default="status",
                       choices=["scan", "audit", "killswitch", "status", "web"],
                       help="Command to run")
    parser.add_argument("-i", "--interface", help="Network interface to use")
    parser.add_argument("-t", "--target", help="Target IP range (e.g., 192.168.1.0/24)")
    parser.add_argument("-c", "--config", help="Path to configuration file")
    parser.add_argument("-v", "--verbose", action="store_true",
                       help="Enable verbose output")
    parser.add_argument("--web", action="store_true",
                       help="Start web interface")
    parser.add_argument("--port", type=int, default=8080,
                       help="Web server port (default: 8080)")
    
    args = parser.parse_args()
    
    # Initialize application
    app = NetworkSentinelApp(
        interface=args.interface,
        config_path=args.config
    )
    
    try:
        if args.command == "scan":
            app.run_network_scan(args.target)
        
        elif args.command == "audit":
            results = app.run_full_audit()
            print("\n" + "="*60)
            print("AUDIT COMPLETE")
            print("="*60)
            print(json.dumps(results, indent=2))
        
        elif args.command == "killswitch":
            confirm = input("WARNING: This will disable all network interfaces. Continue? (y/N): ")
            if confirm.lower() == 'y':
                app.activate_kill_switch()
                print("Kill switch activated. All network interfaces disabled.")
            else:
                print("Cancelled.")
        
        elif args.command == "status" or args.command == "web":
            status = app.get_status()
            print("\n" + "="*60)
            print("NETWORKSENTINEL STATUS")
            print("="*60)
            print(f"Version: {status['version']}")
            print(f"Interface: {status['interface']}")
            print(f"Root Access: {'Yes' if status['is_root'] else 'No'}")
            print(f"Network Devices: {status['statistics']['network_devices']}")
            print(f"Active Alerts: {status['statistics']['alerts']}")
            print("="*60)
            
            if args.command == "web":
                start_web_server(app, port=args.port)
        
    except KeyboardInterrupt:
        print("\n\nInterrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\nError: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


def start_web_server(app: NetworkSentinelApp, port: int = 8080):
    """Start the web interface"""
    from http.server import HTTPServer, SimpleHTTPRequestHandler
    import threading
    import webbrowser
    
    class SentinelHandler(SimpleHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.path = "/web/index.html"
            elif self.path == "/api/status":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(app.get_status()).encode())
            return super().do_GET()
    
    server = HTTPServer(("0.0.0.0", port), SentinelHandler)
    print(f"\nWeb interface available at: http://localhost:{port}")
    print("Press Ctrl+C to stop")
    
    try:
        # Try to open browser
        webbrowser.open(f"http://localhost:{port}")
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down web server...")
        server.shutdown()


if __name__ == "__main__":
    main()