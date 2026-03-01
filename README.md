# Network Intrusion Detection System (NIDS)

A real-time Machine Learning-based Network Intrusion Detection System that combines rule-based heuristics with supervised ML classification to detect malicious network behavior.

## 🎯 Project Overview

This NIDS project provides educational and lab-based network security monitoring by:

- ✅ **Capturing live network traffic** in real-time
- ✅ **Aggregating packets into flows** for statistical analysis
- ✅ **Extracting network features** from traffic flows
- ✅ **Detecting threats** using a hybrid approach:
  - Rule-based detection (Port Scans, SYN Floods, etc.)
  - Supervised ML classification trained on CICIDS2017 dataset
- ✅ **Logging alerts** with detailed threat information

## 🏗️ Project Architecture

### Core Components

```
┌─────────────────────────────────────────────────────────────┐
│                  Intrusion Detection System                  │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌──────────────────┐                                       │
│  │ Packet Capture   │  (Scapy - Live Interface)             │
│  └────────┬─────────┘                                       │
│           │                                                 │
│  ┌────────▼──────────┐                                      │
│  │  Flow Manager     │  (Aggregate packets into flows)      │
│  └────────┬──────────┘                                      │
│           │                                                 │
│  ┌────────▼──────────────┐                                  │
│  │ Detection Engine       │  (Rules + ML Model)             │
│  └────────┬──────────────┘                                  │
│           │                                                 │
│  ┌────────▼──────────┐                                      │
│  │  Alert System     │  (JSON Logging)                      │
│  └────────┬──────────┘                                      │
│           │                                                 │
│        logs/ids_alerts.json                                │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

### Module Details

| Module | Purpose |
|--------|---------|
| **packet_capture.py** | Captures packets from network interface using Scapy |
| **flow_manager.py** | Groups packets into flows, extracts features, manages flow lifecycle |
| **detection_engine.py** | Implements hybrid detection (rule-based + ML classification) |
| **alert_system.py** | Logs alerts to JSON file with timestamps and threat details |
| **ids.py** | Main orchestrator that coordinates all components |

## 📊 Feature Extraction

The Flow Manager extracts the following features from each network flow:

| Feature | Description |
|---------|-------------|
| Destination Port | Target port number |
| Flow Duration | Time between first and last packet |
| Total Fwd Packets | Packets in forward direction |
| Total Bwd Packets | Packets in backward direction |
| Total Length Fwd Packets | Bytes in forward direction |
| Total Length Bwd Packets | Bytes in backward direction |
| Flow Bytes/s | Data throughput |
| Flow Packets/s | Packet rate |
| SYN/ACK/FIN Flags | TCP flag counts |
| Packet Length Mean/Std | Statistical packet size analysis |

## 🚀 Installation

### Prerequisites

- **Python 3.8+**
- **pip** (Python package manager)
- Network interface with administrative/root access for packet capture

### Step 1: Clone/Navigate to Project

```bash
cd c:\Users\asus\OneDrive\Desktop\MY_PROJECTS\NIDS\NIDS_From_Web\nids_project
```

### Step 2: Create Virtual Environment

```bash
# Create virtual environment
python -m venv venv

# Activate virtual environment
# On Windows:
venv\Scripts\activate
# On Linux/Mac:
source venv/bin/activate
```

### Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

### Dependencies

- **scapy** - Packet capture and network analysis
- **numpy** - Numerical computations
- **scikit-learn** - Machine learning models
- **python-nmap** - Network scanning (optional)

## 📝 Usage

### Starting the IDS

```bash
python run.py
```

The system will:
1. Initialize the IDS on your specified network interface
2. Load the pre-trained ML model (`models/rf_nids_model.pkl`)
3. Begin capturing and analyzing live traffic
4. Log alerts to `logs/ids_alerts.json`

### Example Output

```
[*] Starting IDS on interface: MediaTek Wi-Fi 6 MT7921 Wireless LAN Card
[*] Loading trained model...
[✓] Model loaded successfully.
[*] Starting IDS...

Flow: 192.168.1.100:54321 -> 172.16.0.1:80
[!] ALERT: Port Scan detected from 192.168.1.100
    - Threat Type: PortScan
    - Confidence: High
    - Unique Ports Scanned: 15

Flow: 10.0.0.50:5555 -> 8.8.8.8:443
[✓] Classification: BENIGN
```

### Stopping the IDS

Press `Ctrl+C` to gracefully shutdown the system.

## 🤖 Model Training

### Dataset

The system uses the **CICIDS2017** dataset for supervised ML training:

- **Location**: `dataset/MachineLearningCSV/MachineLearningCVE/`
- **Samples**: Multiple CSV files by attack type:
  - `Monday-WorkingHours.pcap_ISCX.csv`
  - `Tuesday-WorkingHours.pcap_ISCX.csv`
  - `Wednesday-workingHours.pcap_ISCX.csv`
  - `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`
  - `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv`
  - `Friday-WorkingHours-Morning.pcap_ISCX.csv`
  - `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`
  - `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`

### Training the Model

```bash
python models/train_supervised_model.py
```

This will:
1. Load and preprocess the CICIDS2017 dataset
2. Train a Random Forest classifier
3. Save the model to `models/rf_nids_model.pkl`
4. Display accuracy and performance metrics

### Attack Types Detected

- **BENIGN** - Normal traffic
- **DoS/DDoS** - Denial of Service attacks
- **Port Scan** - Network reconnaissance
- **Web Attacks** - HTTP-based attacks
- **Infiltration** - Data exfiltration attempts

## 📁 Project Structure

```
nids_project/
│
├── README.md                          # This file
├── PROJECT_DOCUMENTATION.md           # Detailed technical documentation
├── requirements.txt                   # Python dependencies
├── run.py                             # Main entry point
│
├── app/                               # Core application modules
│   ├── __init__.py
│   ├── ids.py                         # Main IDS orchestrator
│   ├── packet_capture.py              # Network packet capture
│   ├── flow_manager.py                # Flow aggregation & feature extraction
│   ├── detection_engine.py            # Threat detection logic
│   └── alert_system.py                # Alert logging
│
├── dataset/                           # Training & test datasets
│   ├── Week_filtered.csv
│   └── MachineLearningCSV/
│       └── MachineLearningCVE/
│           └── [8 daily CICIDS2017 CSVs]
│
├── models/                            # ML models
│   ├── train_supervised_model.py      # Model training script
│   └── rf_nids_model.pkl              # Pre-trained Random Forest model
│
├── tests/                             # Unit tests
│   └── test_ids.py
│
├── logs/                              # Alert logs
│   └── ids_alerts.json                # Detected threats in JSON format
│
└── venv/                              # Python virtual environment
```

## 🔍 Alert Format

Alerts are logged to `logs/ids_alerts.json` in the following format:

```json
{
  "timestamp": "2025-12-15 14:32:45",
  "threat_type": "PortScan",
  "source_ip": "192.168.1.100",
  "destination_ip": "172.16.0.1",
  "source_port": 54321,
  "destination_port": 22,
  "confidence": "High",
  "details": {
    "unique_ports_scanned": 15,
    "syn_count": 25,
    "protocol": "TCP"
  },
  "flow_features": {
    "total_packets": 27,
    "total_bytes": 1080,
    "duration": 2.5
  }
}
```

## 🛡️ Detection Methods

### Rule-Based Detection

Implements heuristic rules for common attack patterns:

1. **Port Scan Detection**
   - Monitors unique destination ports accessed within time window
   - Triggers if threshold exceeded (default: 10 ports in 5 seconds)

2. **SYN Flood Detection**
   - High SYN flag count with low ACK responses
   - Indicates potential DoS/DDoS attempt

3. **Flow-based Anomalies**
   - Unusual packet size distributions
   - Abnormal byte/packet ratios

### Machine Learning Detection

- **Algorithm**: Random Forest Classifier
- **Training Data**: CICIDS2017 dataset (~2.8M samples)
- **Features**: 40+ network flow statistics
- **Output**: Attack type classification

## 🧪 Testing

Run unit tests:

```bash
python -m pytest tests/test_ids.py -v
```

## ⚠️ Important Notes

- **Educational Use Only**: This system is designed for learning and lab environments
- **Root/Admin Access**: Packet capture requires elevated privileges
- **Interface Name**: Update the interface name in `run.py` to match your system:
  ```python
  interface="MediaTek Wi-Fi 6 MT7921 Wireless LAN Card"  # Change to your interface
  ```
- **Performance**: Real-time processing depends on network traffic volume

## 🔧 Troubleshooting

### Model Not Found
```
Error: Model Loading Failed
```
**Solution**: Run `python models/train_supervised_model.py` to train the model

### Interface Error
```
Error: Unknown interface
```
**Solution**: List available interfaces and update `interface` in `run.py`:
```bash
# Windows
ipconfig

# Linux/Mac
ifconfig
```

### Permission Denied
```
PermissionError: Raw sockets require root/admin privileges
```
**Solution**: Run the script with administrator/root privileges

## 📈 Performance Metrics

- **Packet Processing**: ~1000 packets/second
- **Model Inference**: <10ms per flow
- **Memory Usage**: ~150MB baseline
- **Alert Latency**: <500ms from threat detection to logging

## 🔐 Security Considerations

- Use in isolated/controlled environments
- Implement network access controls
- Log alerts for security analysis
- Regularly update threat signatures
- Monitor system resources

## 📚 References

- **CICIDS2017 Dataset**: https://www.unb.ca/cic/datasets/ids-2017.html
- **Scapy Documentation**: https://scapy.readthedocs.io/
- **Scikit-learn**: https://scikit-learn.org/
- **Network Flow Analysis**: RFC 7011 (IPFIX)

## 👤 Author

Network Intrusion Detection System Project

## 📄 License

Educational/Lab Use License

---

**Last Updated**: March 2025
**Status**: Active Development
