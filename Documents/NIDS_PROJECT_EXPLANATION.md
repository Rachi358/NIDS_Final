# SENTINEL Network Intrusion Detection System
## Final Year Project Presentation & Viva Guide

This document is your master guide for understanding, presenting, and defending your NIDS project during interviews, seminars, and viva vivas. It breaks down the entire project from a senior engineering perspective.

---

### Step 1 — Project Overview

#### 1. What this project does
SENTINEL is a **Real-Time Network Intrusion Detection System (NIDS)**. It continuously monitors live network traffic passing through a specific network interface (like your Wi-Fi or Ethernet card), looking for malicious activity. 

Instead of just looking at single packets, it aggregates related packets into **bidirectional flows** (analyzing the communication between two IPs over time). It then uses a Hybrid Detection Approach:
* **Rule-based Signatures:** Catching obvious attacks (Port Scans, SYN Floods) instantly.
* **Machine Learning:** Analyzing 15 extracted behavioral features using a trained Random Forest model to flag complex anomalies (DDoS, Slowloris, Brute-Force).

#### 2. How the system works overall
1. **Sniffing:** A background thread silently captures live network packets.
2. **Aggregation:** Packets are grouped by connection (IP A ↔ IP B) to form a "Flow".
3. **Extraction:** After a flow is idle for a set timeout (e.g., 2 seconds), the system calculates 15 statistical features (like flow duration, byte rate, packet lengths, flags).
4. **Detection:** The extracted features are fed first through hardcoded detection rules, and then through a Machine Learning model.
5. **Storage & Alerting:** If a threat is detected, it is classified by severity (CRITICAL, ANOMALY, SUSPICIOUS). It is instantly sent to the Live Dashboard and securely persisted into an SQLite Database. Benign (safe) traffic is discarded to save storage.

#### 3. The Architecture (Frontend → Backend → Database)
* **Frontend:** A dark-themed, glassmorphism web dashboard built with HTML, CSS, Vanilla JS, Chart.js, Leaflet (geo-mapping), and Vis-network (topology). It operates in the browser and continuously polls the backend for live data.
* **Backend:** A highly concurrent Python application. It runs two main things parallelly: 
  1. The NIDS Engine (packet capture, flow aggregation, detection).
  2. A Flask REST API that serves data to the frontend UI.
* **Database:** SQLite. It stores only malicious flows to save space (80-90% reduction). It uses advanced **SQL Triggers** to automatically calculate attacker intelligence inside the database layer itself, saving Python CPU cycles.

---

### Step 2 — Folder Structure Explanation

```text
nids_project_copy/
│
├── .env                    # Secret environment file: Defines configurations (ports, network interface).
│
├── run.py                  # The Main Entry Point. Runs the whole system.
│
├── config/                 
│   └── settings.py         # Config Layer: Loads `.env` file variables into a frozen dataclass so the rest of the app can easily read them securely.
│
├── app/                    # The Heart of the Application
│   ├── core/               # 🔧 NIDS Engine Layer
│   │   ├── capture.py      # Captures raw packets.
│   │   ├── flows.py        # Aggregates packets into statistical flows.
│   │   ├── engine.py       # Holds the Detection Logic (Rules + ML).
│   │   └── ids.py          # The Orchestrator. Ties capture, flow, and engine together.
│   │
│   ├── db/                 # 💾 Persistence Layer
│   │   └── alerts.py       # Handles saving alerts to SQLite and interacting with DB Triggers.
│   │
│   ├── api/                # 🌐 Web Server Layer
│   │   └── routes.py       # The Flask REST API. Has 14 JSON endpoints used by the dashboard.
│   │
│   └── templates/          # Frontend Web UI
│       └── dashboard.html  # The full HTML/CSS/JS code for the SENTINEL UI.
│
├── scripts/                # 🔨 Developer Utilities
│   ├── simulate_attacks.py # Uses Scapy to shoot fake attacks at itself for demonstration.
│   └── train_model.py      # Script used to train the Random Forest ML model using CIC-IDS-2017 dataset.
│
├── models/                 # 🤖 Trained Machine Learning Artifacts
│   ├── rf_nids_model.pkl   # The actual trained Random Forest model.
│   └── scaler.pkl          # Standardization scaler to normalize live data exactly like training data.
│
├── tests/                  # 🧪 Unit Tests to verify code works.
│   └── test_ids.py         # Tests core functions independently of the live network.
│
└── logs/                   # Auto-generated outputs
    ├── ids_alerts.log      # Text file logging backend errors and alerts.
    └── nids_alerts.db      # The SQLite database holding malicious history.
```

---

### Step 3 — File-by-File Explanation

#### `config/settings.py`
* **Purpose:** Centralized Configuration Management.
* **Problem it solves:** Hardcoding variables (like network interface name or file paths) across 15 files makes a project unmaintainable.
* **Logic:** Uses `python-dotenv` to read the `.env` file. It then builds an immutable (frozen) Python `@dataclass`. If a user changes `NIDS_INTERFACE` in the `.env` file, the entire system adapts without changing a single line of python code. Every other file imports this `settings` object.

#### `app/core/capture.py`
* **Purpose:** Asynchronous Raw Packet Sniffing.
* **Problem it solves:** Network packets arrive intensely fast. Trying to process them on the same thread as sniffing will drop packets.
* **Logic:** Contains `PacketCapture`. It creates a Python `threading.Thread` that runs Scapy's `sniff()` function continuously. As soon as a packet arrives, it instantly pushes it into a `queue.Queue` (a thread-safe buffer) and goes right back to sniffing.

#### `app/core/flows.py`
* **Purpose:** Stateful Flow Tracking and Feature Extraction.
* **Problem it solves:** A single packet means nothing. Only the *behavior* of the flow (IP A talking to IP B) shows threats like DDoS or Slowloris.
* **Key Functions/Logic:**
  * `_get_flow_key()`: Creates a unique string like `TCP-192.168.1.5:5432-8.8.8.8:80`. It sorts the IPs so bidirectional traffic (request and response) fall into the exact same flow bucket.
  * `update_flow()`: Pulls a packet out of the queue, identifies its flow key, and aggressively updates metadata: byte counts, packet counts, TCP flag tallies, and timestamps.
  * `check_expired_flows()`: Runs constantly. If a flow hasn't seen a packet in X seconds (timeout), the flow is considered "dead/complete". It then calculates complex statistics (e.g. Bytes per Second, Packet Length Variance) resulting in exactly 15 engineered features matching the ML model's expectations.

#### `app/core/engine.py`
* **Purpose:** The Brain / Threat Detection.
* **Problem it solves:** Distinguishing between normal traffic and attacks.
* **Logic:** Contains `DetectionEngine`. It loads the ML `.pkl` model and `.pkl` Scaler into RAM on boot. 
  When given a completed flow's 15 features, it runs two sequential algorithms:
  1. **Rule-based evaluation:** It manually checks for known bad patterns. (e.g. If specific single IP has initiated connections to 15 different ports in 3 seconds, label as 'PortScan'. If flow has 50 SYN flags but 0 ACK flags, label as 'SYN_Flood').
  2. **ML Evaluation:** If rules don't catch it, the features are passed into `scaler.transform()` (normalizing the math data to mean=0, std=1), and then `model.predict_proba()`. We ask the Random Forest model: "How confident are you this is malicious?". If confidence is $\ge 50\%$, it's an attack.

#### `app/db/alerts.py`
* **Purpose:** Selective Persistence and Database Intelligence.
* **Problem it solves:** Storing every packet would crash an SQLite DB in hours. Analyzing billions of rows in python for the frontend would freeze the server.
* **Logic:** `AlertSystem`. Contains standard `generate_alert()` which accepts threat data. First, it pushes the alert to an in-memory `deque` (ring buffer) so the dashboard sees it instantly. Second, if severity is SUSPICIOUS or worse, it creates an `INSERT INTO alerts` SQL statement. 
  *Crucial Architecture Point:* The Python code does almost no data analysis. We offboarded analysis to SQLite using standard SQL Triggers.

#### `app/core/ids.py`
* **Purpose:** The Conductor / Main Orchestrator.
* **Problem it solves:** Someone needs to piece together capture, flows, detection, and database.
* **Logic:** `IntrusionDetectionSystem`. The main `start()` function launches the Flask web server in a background thread, launches the PacketCapture in another thread, and enters an infinite `while self.running:` loop. Inside the loop, it constantly moves packets from the Capture queue to the FlowManager, pulls expired flows out of FlowManager, pushes them into the DetectionEngine, and generates alerts in the AlertSystem.

#### `app/api/routes.py`
* **Purpose:** Rest API / Backend to Frontend Bridge.
* **Problem it solves:** The Dashboard browser needs data.
* **Logic:** A standard Flask app factory. Defines 14 distinct JSON endpoints (`@app.route`). E.g., `/api/alerts` returns raw alerts. `/api/intelligence/profiles` queries the SQLite intelligence profiles and returns formatted JSON arrays for the dashboard JavaScript to loop over and display. It also maintains a shared `monitoring_state` dict so the dashboard can pause/stop the IDS loop.

#### `app/templates/dashboard.html`
* **Purpose:** The Cybersecurity User Interface.
* **Logic:** Contains intense CSS for the Glassmorphism UI. The JavaScript runs an asynchronous polling loop (`setInterval` every 4 seconds) making `fetch()` requests to the Flask API. When it gets new data, it dynamically updates text `div`s, redraws Leaflet Maps (using `ip-api.com` to resolve Lat/Long for Attackers), updates Vis-network topology nodes, and triggers `Chart.js` redraws to animate attack statistics smoothly.

#### `scripts/simulate_attacks.py`
* **Purpose:** Demonstrating the IDS in real-time.
* **Logic:** Uses Python `Scapy` to forcefully craft literal network packets that violate TCP/UDP mechanics. 
  * E.g. `simulate_slowloris()` opens a TCP handshake, then sends a partial HTTP header `"GET / HTTP/1.1\r\n"`, and intentionally hangs the connection, mimicking a Slowloris Denial of Service attack exactly as an attacker would.

#### `scripts/train_model.py`
* **Purpose:** Offline Model Generation.
* **Logic:** Not run during live operation. A data scientist runs this to consume the massive `CIC-IDS-2017` dataset. Uses `pandas` to clean data, `sklearn.preprocessing.StandardScaler` to scale it, and `sklearn.ensemble.RandomForestClassifier` to map the 15 behavioral features to a label (Benign or Attack). Finally, uses `joblib.dump` to save the math formula into a `.pkl` file for the live system.

---

### Step 4 — System Flow (The Runtime Pipeline)

1. **Boot:** `run.py` is executed. Settings are loaded. The DB is initialized. The ML model is moved into RAM.
2. **Sniffing (Thread 1):** Scapy sits on the network interface sniffing binary data. It decodes raw Ethernet frames into IP/TCP packets and pushes them instantly to the python `Queue`.
3. **Flow Tracking (Main Thread):** The `while` loop pops a packet, inspects its IPs and Ports, finds its matching "Flow Object" in a dictionary, and increments its byte/packet counters.
4. **Expiry:** Eventually, no packets are seen for a specific flow for 2 seconds. The flow is "expired".
5. **Feature Calculation:** The flow mathematically finalizes itself (e.g., total volume / time elapsed = Bytes per second).
6. **Detection:** The 15 features enter the Rule Engine. If no rule trips, the features enter the Random Forest Model for a probability score. 
7. **Severity Assignment:** Based on the attack type and confidence %, it's labeled NORMAL, SUSPICIOUS, ANOMALY, or CRITICAL.
8. **Persistence:** If $>=$ SUSPICIOUS, SQLite executes an INSERT.
9. **UI Polling:** 4 seconds later, the Dashboard `fetch()` hits Flask over HTTP. Flask queries SQLite/Memory buffers, formats a JSON response, and the browser redraws the UI with a red flashing alert.

---

### Step 5 — Key Algorithms Taught in Depth

#### 1. Bidirectional Flow Identification (Flow Tracking Algorithm)
**Concept:** A single TCP connection involves packets flowing Forward (Client to Server) and Backward (Server to Client).
**Algorithm Implementation:** To ensure a response packet lands in the exact same statistics bucket as the request packet, we mathematically sort the IPs. 
`tuple(sorted([source_ip, destination_ip]))`.
Whether 192.168.1.5 connects to 8.8.8.8, or 8.8.8.8 replies to 192.168.1.5, `sorted()` always yields `('8.8.8.8', '192.168.1.5')`. We use this deterministic tuple as the dictionary key to track the unified conversation.

#### 2. Threat Classification (The Decision Algorithm)
We don't just alert blindly; we assign severity and confidence.
**Algorithm Implementation:**
The ML model outputs a probability matrix, say `[0.10, 0.90]`. This means $10\%$ sure it's Benign, $90\%$ sure it's an Attack.
* Confidence is $0.90$.
* If the attack involves the word "Flood" or "DDoS" AND Confidence $\ge 0.85$, assign severity **CRITICAL**.
* If the attack involves the word "Scan" AND Confidence $\ge 0.70$, assign severity **ANOMALY**.
* If Confidence $\ge 0.50$, assign severity **SUSPICIOUS**.
* Else, assume it's **NORMAL** (Benign).

#### 3. Database Intelligence (Trigger Algorithm)
**Concept:** When an alert is inserted, we want 4 heavily calculated metrics instantly available: Attacker Totals, Session Windows, Threat Scores, Timeline grouping.
**SQL Algorithm Implementation:** Instead of creating a massive Python background task that query/groups/updates thousands of rows every minute, we use SQLite `AFTER INSERT` triggers.
*Example:* When an alert belonging to IP 1.2.3.4 arrives, a trigger automatically says: `INSERT INTO attacker_profiles (ip, count) VALUES ('1.2.3.4', 1) ON CONFLICT(ip) DO UPDATE SET count = count + 1`. This allows complex intelligence derivation to finish in microseconds directly on the disk layer with exactly $O(1)$ Python complexity.

---

### Step 6 — Frontend Explanation
The frontend (`dashboard.html` + `/api/routes.py`) completely decouples the user interface from the detection logic via REST API.

* **DOM/JS Logic:** The JavaScript state keeps track of `lastAlertCount` and IP addresses it has already "seen". 
* **API Polling Mechanism:** The JS has a single `setInterval` wrapper that performs `Promise.all` async fetches to `/api/stats`, `/api/alerts`, `/api/intelligence`.
* **Map Rendering:** When a new IP is seen in an alert, JS triggers an outward HTTP request to `ip-api.com` to lookup the Lat/Long coordinates. On success, it calls the `Leaflet.js` API `L.circleMarker().addTo(geoMap)` to place a red dot on the world map.
* **Control Mechanism:** Pressing "Pause" on the UI triggers a `POST` request to `/api/control`. Flask updates a Python `dict` in memory. The NIDS loop dynamically checks this specific dictionary key before processing packets. If the value says "paused", it drops the packet, achieving real-time hardware flow control via a web GUI.

---

### Step 7 — The Database Architecture
* Schema relies entirely on SQLite mapped to `logs/nids_alerts.db`.
* **Why only store malicious packets?** A normal 1Gbps network creates ~1,000,000 packets per minute. Logging this to SQLite will consume GBs per day and crush I/O bandwidth. Since most traffic is background noise (YouTube, Normal browsing), we implement **Selective Persistence**. We hold normal packets in a 200-item RAM buffer (Deque) only so the live dashboard feed looks active. SQLite only receives an `INSERT` command if the DetectionEngine flagged a threat. This yields massive storage savings (80-90%).
* **Tables:**
  `alerts`: The raw insertion layer.
  `attacker_profiles`: Aggregated unique attackers.
  `threat_sessions`: Groups threats by IP per 5-minute block.
  `threat_scores`: Uses a weighted algorithm (Critical = 10pts, Anomaly = 5pts).
  `timeline_events`: Time-series grouping for the line chart.

---

### Step 8 — Weaknesses, Improvements, & Production Hardening

When presenting this project, acknowledging weaknesses proves senior-level engineering understanding.

#### 1. Weak Parts of the System
* **GIL (Global Interpreter Lock):** Python's GIL means multithreading is limited. Our `PacketCapture` thread and `NIDS Processor` thread fight for CPU effectively. On a massive 10Gbps corporate network, Python will drop packets.
* **Flow Timeout Delay:** Because flows must "expire" (wait 2 seconds) to calculate features, our detection is inherently delayed by 2 seconds. A single malicious packet sent today won't trigger an alert until ~2s later.
* **SQLite Write Locking:** SQLite locks the entire database on writes. Under a massive DDoS attack, the concurrent API reads and Engine writes will cause `database is locked` errors.

#### 2. Architecture Improvements (Moving to Enterprise Production)
To make this a true Enterprise application:
* **Switch from SQLite to PostgreSQL / TimescaleDB.** TimescaleDB is built explicitly for high-velocity time-series insertions.
* **Move to Asynchronous Message Queues:** Instead of a python `queue.Queue()`, use **Kafka** or **Redis or RabbitMQ**. 
* **Language Shift:** Rewrite the packet capture (`app/core/capture.py`) in **C, Rust, or Go** using eBPF/DPDK to catch packets precisely at line-rate, and feed them to the Python ML engine via Kafka. Python is too slow for 10Gbps raw ethernet sniffing.

#### 3. Security Improvements
* **End-to-End Encryption:** The dashboard runs on HTTP port 5000. It needs an Nginx Reverse Proxy terminating TLS (HTTPS).
* **Authentication:** There is no login screen. Anyone hitting port 5000 can click "Delete Database". JWT (JSON Web Token) authentication must be added to the Flask API.
* **Adversarial ML Resiliency:** An attacker could craft fake packets intentionally designed to manipulate the Random Forest's feature extraction, effectively "poisoning" or bypassing the detection boundary. Evolving the system to use Deep Learning Auto-Encoders might capture harder-to-forge complex timing relationships.

---

### Step 9 — Detailed Feature Deep-Dives

Here is an architectural and functional breakdown of every core visual component and backend intelligence mechanism powering the SENTINEL GUI.

#### 1. Dashboard Overall Stack
* **Frontend Technologies:** HTML5, modern CSS (using CSS Variables for theming like dark/light mode), and pure Vanilla JavaScript (DOM manipulation and API fetching).
* **Styling Paradigm:** Glassmorphism UI using CSS `backdrop-filter: blur()`, giving panels a modern, translucent appearance sitting over a dark gradient background.
* **Backend Bridge:** The UI communicates with the Python Flask Backend through asynchronous `fetch()` API calls hitting various endpoints (e.g., `/api/stats`, `/api/alerts`, `/api/intelligence`). It uses `setInterval()` wrapper to poll the server every 4 seconds, establishing pseudo-real-time updates without the overhead of WebSockets. 

#### 2. Live Logs
* **How It Works:** NIDS background components (Capture, Engine) strictly use Python's standard `logging` module. Normal logs are printed to the console.
* **Behind the Scenes:** In `app/api/routes.py`, there is a custom logging handler (`_DashboardLogHandler`). As the Python engine logs activities, this handler instantly duplicates and truncates logs into an in-memory Python `deque` (a ring-buffer, bounded to 200 items). The browser queries `/api/logs` to pull these raw textual logs and injects them into a scrollable `<div>` on the dashboard, color-coding warnings and errors using CSS. 

#### 3. Alerts & Intrusion Feed
* **How It Works:** Shows a live updating table of threat events including the exact timestamp, severity badge, attack type, source IP, and target destination.
* **Behind the Scenes:** Contains a memory-cached circular buffer in `AlertSystem`. Any packet classified as a threat is inserted instantly. The frontend pulls `/api/alerts`, mapping over the JSON to dynamically build HTML table rows. If a new alert has a "CRITICAL" severity badge, the UI triggers a browser-native toast notification and plays an HTML5 audio tone.
* **Filtration:** Users can filter live alerts by severity, type, or specific IPs. This filtering is done client-side in the browser using JS array `filter()` functions to ensure rapid UI responsiveness without querying the DB repeatedly.

#### 4. Selective Storage
* **How It Works:** Demonstrates extreme enterprise storage efficiency. Not all traffic is stored. Only malicious threats are persisted to disk.
* **Behind the Scenes:** An active 1 Gbps network can see over a million packets per minute. Logging all to an SQLite file will paralyze I/O and explode file sizes. `AlertSystem` categorizes threats. Traffic marked "NORMAL" resides only transiently in memory so the Live Logs can prove the system is active. Traffic marked "SUSPICIOUS", "ANOMALY", or "CRITICAL" triggers an `INSERT INTO alerts` SQL command. This architecture commonly saves 80% to 90% of database bloat. 

#### 5. Database Intelligence (SQLite Triggers)
* **What It Solves:** Querying millions of alert rows using Python Pandas to calculate statistics would freeze the Flask server under load.
* **Behind the Scenes:** Instead of writing Python logic to update statistics, the architecture offloads this entirely to SQLite using `AFTER INSERT` SQL Triggers. Whenever a new alert record inserts into the `alerts` table, four triggers automatically fire inside the database layer in micro-seconds:
  1. `trg_update_attacker_profile` Upserts IP counts, attack history, and averages.
  2. `trg_update_threat_session` Groups alerts functionally by 5-minute time buckets (`YYYY-MM-DD HH:MM`). 
  3. `trg_update_threat_score` Maintains a dynamically compounded numeric Threat Score using severity weighting (Critical = 10 points, Anomaly = 5 points).
  4. `trg_update_timeline_event` Maintains aggregate sums used precisely for drawing the timeline chart.
* **Result:** The Python backend does $O(1)$ read queries and the database remains incredibly optimized.

#### 6. Analytic & Threat Gauge
* **How It Works:** A visual SVG half-circle indicating the total network stress/danger level ranging from 0% to 100%. 
* **Behind the Scenes:** Powered purely by CSS, SVG paths, and JS logic. JavaScript filters alerts for the last 5 minutes. It algorithmically increases the gauge percentage heavily if the alerts contain "CRITICAL" severities or if there is a massive volume of "SUSPICIOUS" alerts. The SVG path `stroke-dasharray` attribute is recalculated dynamically in JavaScript to visually "fill" the gauge with a linear-gradient from green (safe) to red (danger).

#### 7. Alert Timeline
* **How It Works:** A line chart plotting the volume of attacks on a per-minute basis, allowing security analysts to visualize attack wave intensity.
* **Behind the Scenes:** Uses the external open-source library **Chart.js**. The Flask backend pulls data from our Database Intelligence table `timeline_events` via `/api/timeline`. The JS unpacks this into `labels` (time strings) and `data` (counts) and calls `timelineChart.update()`.

#### 8. Attack Distribution
* **How It Works:** A Doughnut Chart breaking down the relative percentage of different attacks (like 60% PortScans vs 40% DDoS).
* **Behind the Scenes:** Uses **Chart.js** doughnut configuration. It reads the aggregated dataset pulled from `/api/stats`. The UI constantly recalculates slices and maps them to a pre-defined array of 10 static CSS hex colors to maintain visual consistency.

#### 9. Geo-IP Attack Map
* **How It Works:** Plots red and orange pulsating dots on a dark world map showing the exact physical origin location of attacking IPs.
* **Behind the Scenes:** Uses **Leaflet.js** (an open-source interactive mapping library). 
  1. The UI parses incoming alerts and extracts unique Source IPs.
  2. It filters out internal LAN IPs (e.g. `192.168.x.x` or `10.x.x.x`).
  3. It issues an asynchronous HTTP GET request to a free 3rd party geolocation API (`ip-api.com/json/{IP}`).
  4. Upon receiving Latitude and Longitude coordinates, it uses `L.circleMarker().addTo(geoMap)` to plot the dot.
  5. It stores mapped IPs in a Javascript `Set()` variable (`seenIPs`) so it does not redundantly lookup and rate-limit the Geo API.

#### 10. Network Topology
* **How It Works:** An interactive nodular web displaying how Attacker IPs are linking to specific physical/internal destination targets.
* **Behind the Scenes:** Powered by the **Vis-Network** physics simulation engine. The nodes (IP addresses) behave like magnets under simulated gravitational equations (`forceAtlas2Based` physics solver). 
  * Red nodes = High Severity Attackers
  * Orange / Cyan nodes = Modifiers or Targets
  * When alerts arrive, JS parses `source_ip` and `destination_ip`, adds them as `Dataset` nodes, and creates an adjoining line (`edge`) between them.
