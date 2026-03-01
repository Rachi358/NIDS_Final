Network Intrusion Detection System (NIDS) — Project Documentation
1. Introduction

The goal of this project is to build a real-time Machine Learning-based Network Intrusion Detection System (NIDS) that:

✅ Captures live network traffic
✅ Aggregates packets into flows
✅ Extracts statistical features from network flows
✅ Detects malicious behavior using a hybrid approach:

Rule-based detection (PortScan, SYN flood, etc.)

Supervised ML classification trained on CICIDS2017 dataset

This tool is designed for educational and lab use only.

2. Motivation

Network security is critical in modern systems. Traditional IDS (Snort, Suricata) use static rules, which fail to generalize to unknown attacks. Combining:

✔ Flow-based feature extraction
✔ Machine Learning classification
✔ Rule-based heuristics

results in a more adaptive intrusion detection system.

3. What We Did
3.1 Packet Capture

We used Scapy to capture packets on a live interface (Wi-Fi/Ethernet).
Packets are placed into a Python queue for processing.

3.2 Flow Manager

A flow is defined by:

(source_ip, destination_ip, source_port, destination_port, protocol)

FlowManager:

Groups packets into flows

Tracks statistics such as:

Total packets

Bytes

Flags counts (SYN, ACK, FIN)

Packet size statistics

Duration

Expires flows after inactivity/hard timeout

Output: Feature dictionary compatible with ML model training data.

3.3 Feature Extraction

Features collected for each flow:

Feature	Description
Destination Port	Port number
Flow Duration	Time between first and last packet
Total Fwd Packets	Packets sent in forward direction
Total Bwd Packets	Packets sent in backward direction
Total Length of Fwd Packets	Bytes forward
Total Length of Bwd Packets	Bytes backward
Flow Bytes/s	Bytes per second
Flow Packets/s	Packets per second
SYN/ACK/FIN Flags	Counts of TCP flags
Packet Length Mean/Std	Statistical packet size
Idle Mean	Placeholder
Active Mean	Same as duration

Final output from FlowManager is passed to DetectionEngine.

3.4 Detection Engine

Hybrid detection:

✔ Rule-based heuristics

Port scan (many unique ports)

SYN Flood (high SYN count, low ACK)

✔ Supervised ML classifier

RandomForestClassifier trained on CICIDS17

Predicts attack type or BENIGN

3.5 Alert System

Alerts are printed/logged with:

Attack type

Source IP

Confidence

Features snapshot

4. What We Did Not Do

❌ Support for UDP or ICMP flows
❌ Full CICFlowMeter feature set
❌ Deep packet inspection or payload analysis
❌ Auto firewall rule blocking
❌ Web dashboard (yet)
❌ Long-term storage of flow logs

These are future improvement areas.

5. How the System Works – Workflow Diagram (ASCII)
      +---------------------------+
      |   Network Interface       |
      | (Wi-Fi/Ethernet Card)     |
      +------------+--------------+
                   |
                   v
      +---------------------------+
      |    PacketCapture (Scapy)  |
      |  Reads packets & queues   |
      +------------+--------------+
                   |
                   v
      +---------------------------+
      |    FlowManager            |
      |  Groups packets → flows   |
      +------------+--------------+
                   |
                   v
      +---------------------------+
      |   DetectionEngine         |
      | Rule + ML classification |
      +------------+--------------+
                   |
                   v
      +---------------------------+
      |     AlertSystem           |
      | Logs / Prints alerts      |
      +---------------------------+
6. Training the ML Model

We trained a RandomForest model on CICIDS2017 dataset:

Steps:

Load processed CSV (Week_filtered.csv)

Extract relevant features

Train classifier

Save model as rf_nids_model.pkl

Performance on test data:

Accuracy: 0.99
Good detection on:
- PortScan
- DDoS
- DoS Hulk
- FTP-Patator
Error on low support classes:
- Web attacks (XSS/SQL)

This model is loaded during live IDS execution.

7. How to Test Attacks

To test your IDS in a lab environment:

Using WSL Kali:
sudo apt update
sudo apt install nmap hping3 slowhttptest apache2-utils -y
Port Scan
nmap -sS -T5 -p 1-5000 <TARGET_IP>
SYN Flood
sudo hping3 -S --flood -p 80 <TARGET_IP>
HTTP Flood
ab -n 10000 -c 200 http://<TARGET_IP>/

These traffic patterns should trigger:

Rule-based detection

Possibly ML classification

8. Limitations

HTTPS normal traffic rarely triggers ML model

ML model may not generalize to real traffic distributions

Model trained on offline dataset do not exactly match live traffic

To fix this:

Retrain using your own live captured flows

Normalize features

Add more dataset classes

9. Future Improvements

✔ Build dashboard UI (Flask + charts)
✔ Add auto-blocking (Windows firewall, iptables)
✔ Store flows in database (SQLite/PostgreSQL)
✔ Add anomaly scores
✔ Add unsupervised ML detection

10. Folder Structure
nids_project/
├── app/
│   ├── packet_capture.py
│   ├── flow_manager.py
│   ├── detection_engine.py
│   ├── alert_system.py
│   ├── ids.py
├── models/
│   ├── rf_nids_model.pkl
├── dataset/
│   ├── Week_filtered.csv
├── run.py
├── train_supervised_model.py
├── PROJECT_DOCUMENTATION.md
11. Conclusion

This NIDS project is now:

📌 Real-time flow-based
📌 ML-assisted intrusion detector
📌 Hybrid rule + supervised classifier
📌 Demo-ready with live attacks

You can demonstrate:

✔ Normal traffic → BENIGN
✔ PortScan → DETECTED
✔ SYN Flood → DETECTED
✔ Flow table working


📌 1) Sequence Diagram
+------------------+         +----------------+         +----------------------+
| PacketCapture    |         | FlowManager    |         | DetectionEngine       |
+------------------+         +----------------+         +----------------------+
         |                             |                             |
         | sniff packet                |                             |
         |---------------------------->|                             |
         |                             |                             |
         |                             | update_flow(packet)         |
         |                             |---------------------------->|
         |                             |                             |
         |                             |  if flow expired            |
         |                             |  finalize & extract features|
         |                             |<----------------------------|
         |                             |                             |
         |                             | return flow features        |
         |<----------------------------|                             |
         |   push to queue             |                             |
         |                             |                             |
         |                             |                             |
         |                             |           classify()        |
         |                             |---------------------------->|
         |                             |                             |
         |                             |     predict or rule detect  |
         |                             |<----------------------------|
         |                             |                             |
         |   if attack                 |                             |
         |<----------------------------|                             |
         | generate alert              |                             |
         |                             |                             |


📌 2) Class Diagram
+-----------------------+
|   PacketCapture       |
|-----------------------|
| -packet_queue: Queue  |
|-----------------------|
| +start_capture(iface) |
| +stop()               |
+-----------------------+

          |
          v

+-----------------------+
|    FlowManager        |
|-----------------------|
| -flows: dict          |
| -flow_timeout: float  |
|-----------------------|
| +update_flow(packet)  |
| +_finalize_flow(key)  |
+-----------------------+

          |
          v

+-----------------------+
|  DetectionEngine      |
|-----------------------|
| -model                |
| -port_tracker         |
|-----------------------|
| +detect_threats(fl)   |
+-----------------------+

          |
          v

+-----------------------+
|    AlertSystem        |
|-----------------------|
| +generate_alert(…)    |
+-----------------------+

          |
          v

+-----------------------+
|        IDS (main)     |
|-----------------------|
| -packet_capture       |
| -flow_manager         |
| -detection_engine     |
| -alert_system         |
|-----------------------|
| +start()              |
+-----------------------+


📌 3) Deployment Instructions
A. Requirements

✔ Windows 10/11
✔ Python 3.8+
✔ Scapy
✔ joblib
✔ pandas
✔ WSL (for attack simulation)

B. Install Python Dependencies
pip install scapy pandas joblib numpy
C. Prepare Dataset (for training)

Put your CICIDS .csv in:

nids_project/dataset/Week_filtered.csv

Train model:

python models/train_supervised_model.py

Verify model saved as:

models/rf_nids_model.pkl
D. Run the IDS
python run.py
E. (Optional) Attack Testing (WSL Kali)
wsl --install

Install tools:

sudo apt update
sudo apt install nmap hping3 apache2-utils slowhttptest

Run attacks:

nmap -sS -T4 -p 1-5000 <YOUR_IP>
sudo hping3 -S --flood -p 80 <YOUR_IP>
ab -n 5000 -c 200 http://<YOUR_IP>/
📌 4) PowerPoint Summarization


=======================================================================================================
Here’s a slide-by-slide outline you can use to create your presentation:

Slide 1 — Title
Network Intrusion Detection System (NIDS)
Using Machine Learning & Flow-Based Detection
Slide 2 — Project Motivation
• Traditional IDS limited by static rules
• Need dynamic detection
• Apply ML + rules to detect real attacks
Slide 3 — Architecture Overview
PacketCapture → FlowManager → DetectionEngine → AlertSystem

(Include the class or sequence diagram)

Slide 4 — Flow Feature Engineering
• 5-tuple identification
• Packet counts & bytes
• Flags, durations
• Flow statistics matching CICIDS dataset
Slide 5 — Hybrid Detection
Rule-based: PortScan, SYN flood
ML-based: Supervised classifier (CICIDS)
Slide 6 — Training & Model Performance
• Dataset: Week_filtered.csv
• RandomForest classifier
• Accuracy ≈ 0.99
• Strengths & weaknesses
Slide 7 — Live IDS Demo
• Normal browsing → BENIGN
• nmap scan → DETECTED
• SYN flood → DETECTED

(Include screenshots)

Slide 8 — Limitations
• HTTPS normal traffic
• Model not trained on live distribution
• Limited feature set vs CICFlowMeter
Slide 9 — Future Improvements
• Dashboard UI
• Database logging
• Auto firewall blocking
• More features & retraining
Slide 10 — Conclusion
• Real-time flow-based NIDS built
• Hybrid detection
• Lab-tested attacks detected
• Research + practical
🔥 Diagrams (ASCII) You Can Include
Workflow
Network →
   Captured → Flow → Feature Vector → Classifier → Alert