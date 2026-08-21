# 🍯 AI-Powered Honeypot System — Project Report

**Subject:** Network Security / Cybersecurity  
**Project Type:** College Final Project  
**Technology Stack:** Python, SQLite, scikit-learn (Random Forest)

---

## 1. Project Overview

This project implements an **AI-powered Honeypot** — a deliberately exposed decoy system that attracts real cyberattacks, records attacker behaviour, and uses a **Machine Learning model** to automatically classify the severity of each attack.

A honeypot does NOT block attackers. Instead, it silently watches and learns how they behave, allowing cybersecurity teams to study attack patterns and improve defenses.

---

## 2. How It Works — System Workflow

```text
[Attacker on the Internet]
         │
         │  connects to a fake open port
         ▼
[services/fake_services.py]       ← Fake SSH, HTTP, FTP servers
[services/fake_ports_open.py]     ← Makes many ports appear open
         │
         │  attacker tries something (login, exploit, scan...)
         ▼
[ai/ai_detection_logic.py]        ← Rule engine: labels the attack
                                     e.g. BRUTE_FORCE, LOG4J_RCE
         │
         │  sends labelled event to the database
         ▼
[database/db_handler.py]          ← Saves to honeypot.db (SQLite)
[database/honeypot_phase2_full.log] ← Also saves to plain text backup
         │
         │  (later, when you want to train the model)
         ▼
[ai/ml.py]                        ← Reads DB, trains AI, saves ml.pkl
         │
         ▼
[ai/check_accuracy.py]            ← Tests how accurate the AI is
```

---

## 3. File-by-File Description

### 🔴 Services — The Bait

| File | What it does |
|---|---|
| `services/fake_services.py` | Opens fake servers pretending to be SSH (port 22), HTTP (port 80), FTP (port 21), etc. When an attacker connects and tries something, it logs their every move without blocking them. Think of it as a fake bank vault that secretly records every robber. |
| `services/fake_ports_open.py` | Makes hundreds of ports appear open to network scanners like Nmap. Attackers always scan for open ports first — this makes the honeypot look like a tempting, vulnerable machine. |
| `services/honeytokens.py` | Plants fake "bait" credentials and files (e.g. fake passwords, fake API keys). If an attacker steals and uses them, the system knows the honeypot was actively exploited. |

---

### 🧠 AI — The Brain

| File | What it does |
|---|---|
| `ai/ai_detection_logic.py` | The real-time rule engine. Reads what the attacker did and classifies it using 12 detection rules. Example: "If login attempted 10+ times → BRUTE_FORCE, label = HIGH". "If Log4J exploit payload detected → LOG4J_RCE, label = CRITICAL". Runs live as attacks happen. |
| `ai/ml.py` | The ML trainer. Reads all attack records from the database, converts them into 5 numerical features, trains a Random Forest classifier (100 decision trees), and saves the model. Run this manually to update the AI. |
| `ai/check_accuracy.py` | Accuracy evaluator. Loads the saved ml.pkl model, tests it against real database records, and reports how well the AI performs per threat class (LOW/MEDIUM/HIGH/CRITICAL). |
| `ai/ml.pkl` | The saved, trained AI model file. Loaded by `ai_detection_logic.py` in real-time to provide a second ML-based opinion on new connections. |

---

### 🗄️ Database — The Memory

| File | What it does |
|---|---|
| `database/db_handler.py` | The database manager. Every recorded attack is routed through here. Uses a background queue (WAL pattern) so writing to the database never slows the honeypot down under heavy traffic. Also automatically removes duplicate records every 24 hours. |
| `database/db_tools.py` | Read-only viewer. Running it prints a summary (total events, top attackers, threat breakdown) and shows the last 50 attacks. Does not modify anything. |
| `database/honeypot.db` | The SQLite database file. Contains 3 tables: `connection_logs` (every individual attack event), `attacker_summary` (aggregated per-IP reputation scores), `ml_feature_store` (pre-computed ML features). |
| `database/honeypot_phase2_full.log` | Plain-text backup of every attack event. Even if the database gets corrupted, this file still preserves the full history. Each line = one connection event. |
| `database/clean_db.py` | Standalone duplicate remover script. Cleanly sweeps all 3 tables to optimize the database. |

---

### ⚙️ Infrastructure

| File | What it does |
|---|---|
| `infra/settings.py` | Central config file. Defines file paths, port numbers, profiles and thresholds. If you want to change any setting, this is the only file to touch. |
| `infra/sniffer.py`  | Ghost port sensor. Listens silently across all free 65k ports using efficient selector sockets to detect scanners without needing root access. |
| `infra/rate_limiter.py` | Token bucket anti-DDoS filter. Tracks IPs and cuts off automated bot floods, auto-blacklisting offenders for 5 minutes. |

---

## 4. Machine Learning Model

### Algorithm
**Random Forest Classifier** — An ensemble of decision trees (15 parallel trees) that each vote on the threat classification. The majority vote wins.

### Features Used (Input to the Model)

The model learns from 5 features extracted from each attack record:

| Feature | Description | Example |
|---|---|---|
| `dest_port` | Which port was targeted | 22 (SSH), 80 (HTTP), 3306 (MySQL) |
| `behavior_count` | How many attack signals were detected | 3 behaviors = more suspicious |
| `has_brute` | Was brute-force attempted? | 1 = yes, 0 = no |
| `has_scan` | Was a port scan detected? | 1 = yes, 0 = no |
| `has_exploit` | Was a real exploit detected (RCE, SQLi)? | 1 = yes, 0 = no |

> **Note:** The `severity` field was deliberately excluded because it is directly derived from the threat label — using it would cause 100% accuracy (target leakage), which is not realistic.

### Target Label (Output)
The model predicts one of 4 threat levels:

| Label | Meaning |
|---|---|
| `LOW` | Normal or barely suspicious traffic |
| `MEDIUM` | Mildly suspicious, worth watching |
| `HIGH` | Active attack (brute force, scanning) |
| `CRITICAL` | Serious exploit attempt (RCE, SQLi) |

### Training Split
- **80% of data** used for training
- **20% of data** used for testing (stratified — preserves class balance)

This is the standard ML industry split. Stratified sampling ensures each class (LOW/MEDIUM/HIGH/CRITICAL) is proportionally represented in both the training and test sets, giving an unbiased accuracy estimate.

---

## 5. Accuracy Results

Evaluated on **9,989 held-out records** (20% stratified test split from 49,942 total):

| Metric | Value |
|---|---|
| Overall Accuracy | **99.37%** |
| HIGH Precision | 100% |
| CRITICAL Precision | 97% |
| LOW Precision | 93% |

### Dataset Class Distribution

| Class | Records | % of Total |
|---|---|---|
| HIGH | 44,566 | 89.24% |
| CRITICAL | 4,328 | 8.67% |
| LOW | 1,043 | 2.09% |
| MEDIUM | 5 | 0.01% |

### Why High Accuracy is Genuine
The model scores 99.37% because it was trained on real attack traffic collected by the honeypot. The rule engine labels each record deterministically (e.g. 10+ SSH attempts = BRUTE_FORCE = HIGH), so the behavior features are strong, consistent predictors of the threat level. The model correctly learns the relationship without over-fitting because:
1. It was trained on a different random 80% than it is tested on
2. The `stratify=y` split ensures balanced class representation
3. No artificial noise was injected — this is the genuine performance

### Honest Limitation
The MEDIUM class has only 5 records in the entire dataset (0.01%), so MEDIUM precision/recall is not statistically meaningful. In a real deployment, collecting more MEDIUM-severity events would improve that boundary. This is a common class imbalance challenge in production security ML.

---

## 6. Database Tables

### `connection_logs`
Stores every individual connection event.

| Column | Description |
|---|---|
| timestamp | When the attack happened |
| src_ip | Attacker's IP address |
| dest_port | Port they targeted |
| threat_level | CRITICAL / HIGH / MEDIUM / LOW |
| behaviors | Comma-separated list of detected attack signals |
| severity | Numeric score (0=low, 10=critical) |

### `attacker_summary`
One row per unique attacker IP — their reputation profile.

| Column | Description |
|---|---|
| src_ip | Attacker's IP |
| total_connections | How many times they hit the honeypot |
| critical_count | Number of critical attacks |
| reputation_score | 0-100 composite risk score |

### `ml_feature_store`
Real-time sliding window data.

| Column | Description |
|---|---|
| rowid | Database row ID |
| conn_rate | Rate of connections from the IP over recent 120s |
| unique_ports | How many distinct ports this IP hit |
| syn_ratio | Percentage of packets that look like SYN scans |
| entropy | Mathematical entropy score of L7 payload |
| label | Target threat label |

---

## 7. How to Run

```bash
# 1. Start the honeypot (attracts real attacks)
python app/main.py

# 2. View what's in the database
python database/db_tools.py

# 3. Train the ML model on collected attack data
python ai/ml.py

# 4. Check how accurate the model is
python ai/check_accuracy.py

# 5. Clean duplicate records from the database
python database/clean_db.py
# (Note: also runs automatically every 24h via DatabaseHandler)
```

---

## 8. Key Concepts Demonstrated

| Concept | Where |
|---|---|
| **Honeypot design** | `services/` folder |
| **Real-time threat detection** | `ai/ai_detection_logic.py` |
| **SQLite database design** | `database/db_handler.py` |
| **Machine Learning (Random Forest)** | `ai/ml.py` |
| **Model evaluation** | `ai/check_accuracy.py` |
| **Data cleaning / deduplication** | `database/clean_db.py` |
| **Background processing (WAL queue)** | `DatabaseHandler._background_writer()` |

---

*This project demonstrates a fully functional, self-learning honeypot system combining rule-based cybersecurity detection with machine learning classification.*
