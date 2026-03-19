# Network Intrusion Detection System (NIDS)
## Comprehensive Interview & Seminar Q&A Document

This document encompasses all possible technical, architectural, and conceptual questions that might be asked during a project presentation, seminar, or job interview regarding the Machine Learning-based Network Intrusion Detection System (NIDS).

---

## Table of Contents
1. [Core Concepts & Project Overview](#1-core-concepts--project-overview)
2. [System Architecture & Components](#2-system-architecture--components)
3. [Network Traffic & Flow Processing](#3-network-traffic--flow-processing)
4. [Machine Learning & Detection Logic](#4-machine-learning--detection-logic)
5. [Dashboard & Notification System](#5-dashboard--notification-system)
6. [Practical Scenarios & Attack Simulation](#6-practical-scenarios--attack-simulation)
7. [Limitations & Future Enhancements](#7-limitations--future-enhancements)

---

### 1. Core Concepts & Project Overview

**Q1: What is the main objective of your NIDS project?**  
**A:** The primary goal is to build a real-time, flow-based Network Intrusion Detection System using a hybrid approach. It combines traditional rule-based heuristics with a Machine Learning (Random Forest) classifier to detect both known and unknown malicious network activities locally.

**Q2: What is the difference between an IDS and an IPS? Why did you choose IDS?**  
**A:** An Intrusion Detection System (IDS) only monitors, detects, and alerts on malicious traffic. An Intrusion Prevention System (IPS) goes a step further by actively dropping packets and blocking connections. We built an IDS to focus on accurate detection, analysis, and visualization without risking disruption to legitimate lab or network traffic. Implementing auto-firewall blocking (IPS features) is slated as a future enhancement.

**Q3: Why use a flow-based approach instead of Deep Packet Inspection (DPI)?**  
**A:** DPI inspects the actual payload of packets, which makes it highly effective against signature-based threats but very computationally expensive and almost useless against encrypted traffic (HTTPS/TLS). A flow-based approach analyzes traffic metadata (packet sizes, inter-arrival times, TCP flags, throughput) instead of the payload. This allows our NIDS to detect behavioral anomalies (like DoS, scans) efficiently even in encrypted network streams.

**Q4: How does your system differ from traditional IDS solutions like Snort or Suricata?**  
**A:** Traditional systems rely primarily on static rule sets and signature matching. They are excellent at catching known threats but struggle against zero-day attacks or morphed attack patterns. Our system employs a *hybrid* model. It uses rule-based heuristics to quickly catch obvious attacks (like rapid Port Scans or SYN Floods), but forwards complex flow statistics to an ML classifier (trained on CICIDS2017) to detect subtle or previously unseen anomalies.

---

### 2. System Architecture & Components

**Q5: Can you explain the high-level architecture of your project?**  
**A:** The project workflow consists of four core components communicating sequentially:
1. **Packet Capture (`packet_capture.py`):** Uses Scapy to sniff raw packets from the live network interface and places them into a memory queue.
2. **Flow Manager (`flow_manager.py`):** Reads packets from the queue, groups them into 5-tuple flows, computes statistics (durations, flag counts, bytes), and signals when a flow is complete or expired.
3. **Detection Engine (`detection_engine.py`):** Evaluates completed flow statistics. It first runs fast rule-based checks and then passes the feature vector to the Random Forest ML model for classification. 
4. **Alert System & Dashboard (`alert_system.py`, `dashboard.py`):** Logs detection events to a JSON file (`ids_alerts.json`) and serves a live Flask-based web dashboard to visualize alerts, traffic timelines, and top attackers.

**Q6: Why process packets asynchronously using a queue between Packet Capture and Flow Manager?**  
**A:** Packet sniffing must be as fast as possible to avoid dropping packets on a busy network. If we processed ML classification strictly synchronously for every packet, the sniffer would fall behind the live network speed. By decoupling capture from processing using a memory queue, the sniffer thread can continuously ingest packets while a separate thread handles the heavy lifting of flow assembly and ML inference.

---

### 3. Network Traffic & Flow Processing

**Q7: How do you define a "Network Flow" in your project?**  
**A:** A flow is identified by a unique 5-tuple:
`(Source IP, Destination IP, Source Port, Destination Port, Protocol)`.
Any bidirectional packets matching these five parameters within a certain time window are considered part of the same flow.

**Q8: What features are extracted from the flows?**  
**A:** We extract statistical features designed to match the format of the CICIDS2017 training set. Key features include:
- **Basic:** Destination Port, Protocol
- **Time-based:** Flow Duration
- **Volume:** Total Forward Packets, Total Backward Packets, Total Length of Fwd/Bwd Packets.
- **Rates:** Flow Bytes/s, Flow Packets/s
- **Flags:** SYN, ACK, FIN flag counts
- **Statistical:** Packet Length Mean and Standard Deviation.

**Q9: How do you handle flow expiration?**  
**A:** Network flows don't inherently send an "I'm done" signal unless an explicit `FIN` or `RST` TCP flag is captured. To prevent memory leaks, the `FlowManager` implements a flow timeout mechanism. It periodically checks the active flow dictionary; if no new packets are added to a flow within a specified timeout threshold, the flow is considered "finished", finalized, and sent to the Detection Engine.

---

### 4. Machine Learning & Detection Logic

**Q10: Why did you choose Random Forest for your Machine Learning model?**  
**A:** Random Forest is an ensemble learning method that handles non-linear data well, requires less feature scaling than neural networks, and is highly resistant to overfitting. It also provides excellent inference speed (prediction times < 10ms per flow), making it ideal for real-time traffic classification.

**Q11: What dataset did you use to train the model, and why?**  
**A:** We used the **CICIDS2017 dataset**. It is a widely accepted academic dataset that contains varied, up-to-date attack scenarios (DDoS, Brute Force, XSS, SQL Injection, Infiltration, Port Scans) combined with realistic benign background traffic. It perfectly suits our flow-based feature extraction.

**Q12: How does the hybrid detection engine operate?**  
**A:** Flows undergo two phases of inspection:
1. **Rule-Based:** Extremely fast heuristics that check for absolute threshold violations. For example, tracking if a single Source IP hits >15 unique Destination Ports within 3 seconds triggers a deterministic "PortScan" alert. Similarly, a high ratio of SYN flags with 0 ACK flags triggers a "SYN Flood" alert.
2. **ML Classification:** The flow's statistical features are compiled into a vector, scaled, and passed into `model.predict_proba()`. We extract the class with the highest probability. If the class is anything other than `BENIGN`, an ML-based alert is generated with its respective confidence score.

**Q13: How do you deal with missing data or different feature scales before feeding it to the ML model?**  
**A:** When training the model offline, we handle missing data (imputing NaNs/Infinities left over from division-by-zero, such as Bytes/sec) and apply a `StandardScaler`. During real-time live execution, the `DetectionEngine` loads this exact saved `.pkl` scaler to transform live flow features into the exact normalized distribution the model expects.

---

### 5. Dashboard & Notification System

**Q14: Describe the web dashboard implementation.**  
**A:** The dashboard is built using a **Flask** backend serving a modern HTML/CSS/JavaScript (vanilla JS) frontend. It utilizes a dark, glassmorphism aesthetic tailored for a Security Operations Center (SOC) environment. 
- The Flask app serves API endpoints (`/api/alerts`, `/api/stats`, `/api/timeline`, `/api/logs`).
- The frontend asynchronously polls these endpoints securely to dynamically update alert tables, timeline charts (via Chart.js), flow statistics, and a live console log without needing page refreshes.

**Q15: What management actions can a user perform via the dashboard?**  
**A:** The frontend includes a control panel that hits the `/api/control` endpoint. A user can **Start**, **Pause**, or **Stop** the monitoring feed, allowing them to freeze the data stream and safely investigate a specific threat. Users can also clear the screen or export recent alerts to a CSV file.

**Q16: How are alerts logged persistently?**  
**A:** 
`AlertSystem` appends incidents iteratively to an `ids_alerts.json` file. Each entry meticulously records the timestamp, threat type (e.g., PortScan, DoS Hulk), attacker IP, target IP/Port, alert confidence score, and a snapshot of the flow features that triggered the alert.

---

### 6. Practical Scenarios & Attack Simulation

**Q17: If I run an Nmap scan against your machine, how exactly does the architecture handle it step-by-step?**  
1. **Network Layer:** Nmap sends rapid SYN packets to ports 1-5000 on your IP.
2. **Capture:** `packet_capture.py` sniffs these packets and pushes them to the queue.
3. **Flow Manager:** Sees distinct 5-tuples since the destination port is always different. It starts briefly creating many micro-flows.
4. **Detection Engine:** The rule-based PortScan tracker observes that the Source IP (the Nmap attacker) has communicated with >= 15 unique destination ports within a 3-second rolling window. 
5. **Alert System:** Automatically outputs a `High Confidence Rule-Based PortScan` alert without even needing the ML model.

**Q18: What specific network attacks did you simulate to test your system?**  
**A:** Using WSL/Kali Linux, we simulated:
- **Port Scans:** Using `nmap -sS -p 1-5000`.
- **SYN Floods:** Using `hping3 -S --flood -p 80`.
- **HTTP Floods:** Using `ab -n 5000 -c 200`.
- **Slowloris DoS:** Using `slowhttptest`.

**Q19: How do you handle HTTPS and encrypted payloads?**  
**A:** Because we do not rely on Deep Packet Inspection (DPI) or regex payload matching, our system operates completely independent of payload encryption. A DDoS attack over HTTPS still generates a massive anomalous spike in packets/sec, bytes/sec, and forward packet counts, which the ML model will easily classify as an anomaly, regardless of TLS encryption.

---

### 7. Limitations & Future Enhancements

**Q20: What are the current limitations of your project?**  
**A:**
1. **Dataset Generalization:** The model is trained on an offline CICIDS2017 dataset. Real-world home or enterprise traffic might present a different underlying distribution, potentially triggering false positives for unusual but benign application behaviors.
2. **Processing Bottleneck:** Python's Global Interpreter Lock (GIL) and Scapy's pure Python packet parsing can struggle if subjected to >10,000+ packets per second (Gigabit speeds), leading to dropped packets. 
3. **Detection Scope:** Currently restricted to TCP, UDP, and ICMP; it ignores obscure protocols or fragmented packets.

**Q21: How would you scale or improve this project in an enterprise scenario?**  
**A:** 
1. **Transition to C/C++ or Go:** Replacing Scapy with a high-performance framework like DPDK (Data Plane Development Kit) or completely rewriting the packet sniffer in Go/C to handle multi-gigabit throughput.
2. **Database Migration:** Instead of logging to JSON, migrate logs to Elasticsearch/Logstash/Kibana (ELK stack) or PostgreSQL.
3. **Active Prevention (IPS):** Integrating with `iptables` (Linux) or Windows Firewall APIs to automatically drop packets or block IPs upon high-confidence ML detection.
4. **Unsupervised Learning:** Add an anomaly-detection algorithm (e.g., Isolation Forest, Autoencoders) to catch zero-day attacks that don't fit into the predefined CICIDS classes. 

---
**End of Document.**
