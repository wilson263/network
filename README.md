# NetworkSentinel - Advanced Network Security Platform

A comprehensive college major project featuring a networking security application with AI-powered threat detection, post-quantum cryptography auditing, and advanced network analysis capabilities.

## 🚀 Features

### Sector 01: Recon (Visibility)
- **Multi-Target Network Scanner**: ARP-based discovery of all IP and MAC addresses on local networks
- **BLE Sentinel**: Bluetooth Low Energy (IoT) device scanning and identification
- **SSID Decloaker**: Identification of hidden Wi-Fi networks not broadcasting their names
- **RSSI Heatmapper**: Visual signal strength mapping to locate routers physically

### Sector 02: Tactical (Auditing)
- **Management Frame Stress-Tester**: Deauthentication and Authentication DoS simulations for WPA2/WPA3 resilience testing
- **Beacon Flood Simulator**: Fake SSID flooding to test network congestion handling
- **Channel Hopping Sync**: Automatic frequency synchronization during security audits
- **ARP/DNS Flow Analyzer**: Educational Man-in-the-Middle (MitM) simulation for traffic analysis

### Sector 03: Intelligence (Analysis)
- **AI Anomaly Engine**: Heuristic monitoring of packet volume and size to detect DDoS or data exfiltration
- **Entropy-Based Defender**: Packet payload randomness analysis to detect hidden encrypted channels
- **OSINT Leak Checker**: Integration with breach databases to check for leaked credentials
- **Deepfake Audio Integrity**: Real-time frequency analysis to detect AI-synthesized voices

### Sector 04: Identity & System (Security)
- **Post-Quantum (PQC) Audit**: Checking device encryption against quantum-resistant standards (Kyber/Dilithium)
- **Biometric Behavioral Lock**: Secondary security layer based on interaction patterns
- **Virtual HID Injector**: Scripted keystroke injection testing (BadUSB simulation)
- **Automated Kill-Switch**: One-tap emergency shutdown of all network interfaces

## 🛠️ Technical Stack

- **UI**: Cyber-Obsidian dark theme, Glassmorphism, Tailwind CSS 4.0
- **Engine**: Python 3.12, Scapy (Networking), NumPy (Math/AI)
- **Bridge**: Custom Kivy-to-Android WebView bridge
- **Privilege**: Native Root/Superuser integration

## 📦 Installation

### Prerequisites
- Python 3.10 or higher
- pip (Python package manager)
- Root/Administrator access for full functionality

### Install Dependencies

```bash
cd NetworkSentinel
pip install -r requirements.txt
```

### System Requirements

#### Linux
```bash
# Install system dependencies
sudo apt-get update
sudo apt-get install -y python3-dev libpcap-dev wireless-tools iw rfkill
```

#### macOS
```bash
# Install via Homebrew
brew install libpcap
```

#### Windows
```bash
# Install Npcap for packet capture
# Download from: https://nmap.org/npcap/
```

## 🚀 Usage

### Command Line Interface

```bash
# Run network scan
python main.py scan

# Run full security audit
python main.py audit

# Start web interface
python main.py web --port 8080

# Show system status
python main.py status

# Activate emergency kill switch
python main.py killswitch
```

### Web Interface

Access the web interface at `http://localhost:8080` after running:

```bash
python main.py web
```

## 📁 Project Structure

```
NetworkSentinel/
├── main.py                 # Main application entry point
├── requirements.txt        # Python dependencies
├── config.yaml            # Configuration file
├── README.md              # This file
├── src/
│   ├── __init__.py
│   ├── core/              # Core modules
│   │   ├── __init__.py
│   │   ├── engine.py      # Network engine
│   │   ├── config.py      # Configuration manager
│   │   ├── logger.py      # Logging system
│   │   └── privilege.py   # Root privilege handling
│   ├── recon/             # Sector 01: Recon
│   │   ├── __init__.py
│   │   ├── network_scanner.py
│   │   ├── ble_sentinel.py
│   │   ├── ssid_decloaker.py
│   │   └── rssi_heatmapper.py
│   ├── tactical/          # Sector 02: Tactical
│   │   ├── __init__.py
│   │   ├── stress_tester.py
│   │   ├── beacon_flood.py
│   │   ├── channel_hopper.py
│   │   └── mitm_simulator.py
│   ├── intelligence/      # Sector 03: Intelligence
│   │   ├── __init__.py
│   │   ├── anomaly_engine.py
│   │   ├── entropy_analyzer.py
│   │   ├── osint_checker.py
│   │   └── deepfake_detector.py
│   └── identity/          # Sector 04: Identity
│       ├── __init__.py
│       ├── pqc_auditor.py
│       ├── behavioral_lock.py
│       ├── hid_injector.py
│       └── kill_switch.py
└── web/                   # Web interface
    └── index.html         # Cyber-Obsidian themed UI
```

## ⚠️ Legal Disclaimer

This tool is designed for **educational and authorized security testing purposes only**. 

- Always obtain proper authorization before testing networks you don't own
- Unauthorized access to computer networks is illegal in most jurisdictions
- The developers are not responsible for any misuse of this software
- Use responsibly and ethically

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🤝 Contributing

Contributions are welcome! Please read our contributing guidelines before submitting pull requests.

## 📧 Contact

For questions or support, please open an issue on the project repository.

---

**NetworkSentinel v1.0** - Advanced Network Security Platform
*For authorized security testing only*