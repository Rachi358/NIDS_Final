# 🛡️ SENTINEL — Network Intrusion Detection System

> **Final Year Cybersecurity Project** | Python · Flask · SQLite · Scikit-Learn · Scapy

SENTINEL is a real-time, ML-assisted Network Intrusion Detection System with a live web dashboard, selective SQLite alert storage, and automatic database intelligence via SQL triggers.

---

## ✨ Key Features

| Feature | Description |
|---------|-------------|
| **Live Packet Capture** | Scapy-based sniffer captures TCP / UDP / ICMP traffic |
| **Bidirectional Flow Tracking** | 5-tuple flow records with 15 extracted NetFlow features |
| **Hybrid Detection** | Rule-based signatures + Random Forest ML classifier |
| **Selective Storage** | Only CRITICAL / ANOMALY / SUSPICIOUS alerts written to SQLite (80-90 % storage saved) |
| **Database Intelligence** | 4 SQLite `AFTER INSERT` triggers auto-maintain attacker profiles, sessions, threat scores, and timeline events |
| **SENTINEL Dashboard** | Real-time dark-theme web UI with maps, topology, charts, and alert management |
| **REST API** | 14 JSON endpoints for stats, alerts, intelligence, and CSV export |
| **Env-based Config** | All runtime parameters configurable via `.env` — no code changes needed |

---

## 🗂️ Project Structure

```
nids_project_copy/
│
├── app/                            # Main application package
│   ├── __init__.py                 # Package metadata (version 2.0.0)
│   ├── core/                       # 🔧 NIDS engine
│   │   ├── capture.py              #   PacketCapture — live Scapy sniffer
│   │   ├── flows.py                #   FlowManager   — bidirectional flow tracking
│   │   ├── engine.py               #   DetectionEngine — rules + ML detection
│   │   └── ids.py                  #   IntrusionDetectionSystem — top-level orchestrator
│   ├── api/                        # 🌐 Flask REST API
│   │   └── routes.py               #   All 14 endpoints + dashboard factory
│   ├── db/                         # 💾 Persistence layer
│   │   └── alerts.py               #   AlertSystem — SQLite + 4 intelligence triggers
│   └── templates/
│       └── dashboard.html          # SENTINEL UI (Chart.js, Leaflet, vis-network)
│
├── config/                         # ⚙️ Configuration
│   ├── __init__.py
│   └── settings.py                 # Frozen dataclass loaded from .env
│
├── scripts/                        # 🔨 Developer utilities
│   ├── simulate_attacks.py         # Attack simulator (Port Scan, SYN Flood, etc.)
│   └── train_model.py              # Offline model training (RF, XGBoost, MLP)
│
├── models/                         # 🤖 Trained ML artefacts
│   ├── rf_nids_model.pkl           # Random Forest classifier (runtime default)
│   └── scaler.pkl                  # StandardScaler fitted on training data
│
├── tests/                          # 🧪 Unit tests
│   └── test_ids.py                 # FlowManager + DetectionEngine test suites
│
├── logs/                           # 📋 Auto-created at runtime
│   ├── ids_alerts.log
│   └── nids_alerts.db              # SQLite database with 5 tables + 4 triggers
│
├── dataset/                        # 📂 CIC-IDS-2017 CSV (not committed)
├── .env                            # Runtime secrets (gitignored)
├── .env.example                    # ✅ Config template (committed)
├── requirements.txt
└── run.py                          # Entry point
```

---

## ⚡ Quick Start

### 1. Clone & Install

```bash
git clone <repo-url>
cd nids_project_copy

python -m venv venv
# Windows
venv\Scripts\activate
# Linux / macOS
source venv/bin/activate

pip install -r requirements.txt
```

### 2. Configure

```bash
cp .env.example .env
# Edit .env — set your network interface name
notepad .env        # Windows
nano .env           # Linux
```

Minimum config:
```ini
NIDS_INTERFACE=Wi-Fi          # Windows:  run `Get-NetAdapter` to find the name
                               # Linux:    run `ip link` or `iwconfig`
NIDS_PORT=5000
```

### 3. Run

```bash
# Terminal 1 — start the IDS + dashboard (admin / sudo required for packet sniffing)
python run.py

# Terminal 2 — send simulated attack traffic
python scripts/simulate_attacks.py
```

Open **http://localhost:5000** in your browser.

---

## 🌐 REST API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/` | Dashboard UI |
| `GET` | `/api/alerts` | Recent alerts (`?limit=100&severity=CRITICAL`) |
| `GET` | `/api/stats` | Aggregate statistics + storage efficiency |
| `GET` | `/api/logs` | Live NIDS log buffer (`?limit=50`) |
| `POST`| `/api/control` | Control monitoring (`{"action":"start\|pause\|stop\|clear"}`) |
| `GET` | `/api/storage` | Storage efficiency panel data |
| `GET` | `/api/top-attackers` | Top source IPs by alert count |
| `GET` | `/api/timeline` | Per-minute alert timeline |
| `GET` | `/api/alerts/export` | CSV export (`?severity=ANOMALY`) |
| `GET` | `/api/intelligence` | All 4 trigger tables in one call |
| `GET` | `/api/intelligence/profiles` | Attacker profiles |
| `GET` | `/api/intelligence/sessions` | 5-minute attack sessions |
| `GET` | `/api/intelligence/scores` | Weighted threat scores |
| `GET` | `/api/intelligence/timeline` | Timeline events (`?window=60`) |

---

## 🗄️ Database Schema

SQLite database at `logs/nids_alerts.db`:

```sql
alerts              -- Raw alert log (base table)
attacker_profiles   -- Per-IP totals, attack types, confidence avg
threat_sessions     -- 5-minute attack windows per IP
threat_scores       -- Weighted risk: CRITICAL=10×conf, ANOMALY=5×conf
timeline_events     -- Per-minute alert bucket counts
```

**4 automatic triggers** fire on every `INSERT INTO alerts`:
- `trg_update_attacker_profile`
- `trg_update_threat_session`
- `trg_update_threat_score`
- `trg_update_timeline_event`

---

## 🔍 Detection Engine

### Severity Tiers

| Severity | Attack Types | Confidence |
|----------|-------------|------------|
| 🔴 **CRITICAL** | DDoS, SYN Flood, ICMP Flood | ≥ 0.85 |
| 🟡 **ANOMALY** | PortScan, Brute-Force, Slowloris | ≥ 0.70 |
| 🔵 **SUSPICIOUS** | Any detected threat | ≥ 0.50 |
| ✅ **NORMAL** | Benign flows | — (not stored) |

### Rule-Based Signatures

| Rule | Trigger |
|------|---------|
| Port Scan | ≥ 15 unique destination ports from one source in 3 s |
| SYN Flood | `SYN > 15` and `ACK ≤ SYN × 0.2` |
| DDoS SYN Flood | SYN-only to port 80, no response |
| DDoS UDP Flood | High-volume UDP to port 53 |
| Slowloris | Slow TCP to port 443 with small payloads |
| FTP/SSH Brute-Force | Repeated SYN to port 22 |
| ICMP Flood | ICMP Echo Requests in volume |

### ML Model

- **Algorithm**: Random Forest (200 estimators)
- **Features**: 15 NetFlow-derived features
- **Training**: CIC-IDS-2017 dataset, 80/20 train-test split
- **Output**: `predict_proba` confidence scores

---

## 🧪 Running Tests

```bash
python -m pytest tests/ -v
```

Tests cover:
- TCP / UDP / ICMP flow creation and feature extraction
- Rule-based PortScan and SYN Flood detection
- ML `predict_proba` confidence forwarding (model mocked)

---

## 🤖 Training Your Own Model

```bash
# Place the CIC-IDS-2017 dataset CSV at dataset/Week_filtered.csv
python scripts/train_model.py
```

Outputs `models/rf_nids_model.pkl` and `models/scaler.pkl`.

---

## ⚙️ Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `NIDS_INTERFACE` | `MediaTek Wi-Fi 6 MT7921…` | Network interface |
| `NIDS_HOST` | `0.0.0.0` | Dashboard bind address |
| `NIDS_PORT` | `5000` | Dashboard TCP port |
| `NIDS_FLOW_TIMEOUT` | `2` | Flow idle timeout (seconds) |
| `NIDS_LOG_LEVEL` | `INFO` | `DEBUG` / `INFO` / `WARNING` / `ERROR` |
| `NIDS_LOG_FILE` | `logs/ids_alerts.log` | Log file path |
| `NIDS_DB_PATH` | `logs/nids_alerts.db` | SQLite database path |
| `NIDS_MODEL_PATH` | `models/rf_nids_model.pkl` | ML model path |
| `NIDS_SCALER_PATH` | `models/scaler.pkl` | Feature scaler path |
| `NIDS_PORTSCAN_THRESHOLD` | `15` | Ports before PortScan fires |
| `NIDS_PORTSCAN_WINDOW` | `3` | PortScan detection window (s) |

---

## 🛠️ Architecture

```
run.py
  └─ config.settings            ← loads .env
  └─ app.core.ids
        ├─ app.core.capture     ← Scapy sniffer thread
        ├─ app.core.flows       ← flow aggregation
        ├─ app.core.engine      ← threat detection
        ├─ app.db.alerts        ← SQLite + 4 triggers
        └─ app.api.routes       ← Flask dashboard (daemon thread)
```

**Dependency flow** (no circular imports):
```
config  →  app.db  →  app.api  →  app.core  →  run.py
```

---

## 📋 Requirements

- Python 3.10+
- Npcap (Windows) or libpcap (Linux) for Scapy packet capture
- Admin / `sudo` privileges for raw socket access

---

## 📄 License

For academic use only — Final Year Cybersecurity Project.

---

## 💻 Cheat Sheet: Important Commands

Here is a consolidated list of the most important commands to operate the project:

**1. Setup & Installation**
```bash
# Create and activate virtual environment
python -m venv venv
venv\Scripts\activate      # Windows
source venv/bin/activate   # Linux/macOS

# Install dependencies
pip install -r requirements.txt
```

**2. Configuration**
```bash
# Copy example environment config
cp .env.example .env
```
*(Make sure to update `NIDS_INTERFACE` in your `.env` file to match your active network adapter.)*

**3. Running the NIDS System & Dashboard**
```bash
# Start the system (requires Administrator/root privileges for packet capture)
python run.py
```
*(Once running, the dashboard is accessible at `http://localhost:5000`)*

**4. Attack Simulation**
```bash
# In a separate terminal, trigger simulated attacks against the IDS
python scripts/simulate_attacks.py
```

**5. Model Training**
```bash
# Retrain the ML model (requires CIC-IDS-2017 dataset at dataset/Week_filtered.csv)
python scripts/train_model.py
```

**6. Running Tests**
```bash
# Execute the Pytest test suite
python -m pytest tests/ -v
```
