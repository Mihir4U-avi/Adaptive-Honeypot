# 🍯 Adaptive Honeypot — AI-Powered Intrusion Detection System

[![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python)](https://python.org)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-RandomForest-orange?logo=scikit-learn)](https://scikit-learn.org)
[![SQLite](https://img.shields.io/badge/Database-SQLite-lightblue?logo=sqlite)](https://sqlite.org)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

A **production-grade honeypot** that silently lures attackers, records every move, and uses a **hybrid AI engine** — 12 detection rules combined with a Random Forest classifier — to classify threats in real time.

---

## 🎯 What It Does

A honeypot is a deliberately exposed decoy system. Attackers think they've found a real server; instead, every action they take is silently recorded, classified, and stored.

This system:
- **Attracts** real attacks via fake SSH, HTTP, FTP servers and hundreds of open-looking ports
- **Detects** 12 attack types in real time: brute force, SQLi, Log4J RCE, XSS, port scans, and more
- **Classifies** each connection as `LOW / MEDIUM / HIGH / CRITICAL` using a hybrid AI pipeline
- **Learns** from collected traffic by retraining its ML model on accumulated attack data

---

## 🧠 How the AI Pipeline Works

```
[Attacker connects to a fake open port]
         │
         ▼
[services/fake_services.py]        ← Fake SSH / HTTP / FTP servers
[services/fake_ports_open.py]      ← 65k ports appear open to scanners
         │
         ▼
[ai/ai_detection_logic.py]         ← Hybrid detection engine:
  Step 1: Rule Engine (12 rules)   ← Detects known patterns via regex + heuristics
  Step 2: ML Model (second opinion) ← Random Forest validates using same features
         │
         ▼
[database/db_handler.py]           ← Saves to SQLite (WAL queue, non-blocking)
         │
         ▼  (run manually to retrain)
[ai/ml.py]                         ← Trains Random Forest on collected attack data
[ai/check_accuracy.py]             ← Evaluates model against held-out DB records
```

### Why Hybrid?
Rules catch **known attack signatures** instantly. ML acts as a **second-opinion validator** — it can upgrade a threat level when behavior patterns suggest something the rules didn't explicitly match. Both use the same 5 features so training and runtime inference are identical.

---

## 🤖 Machine Learning Model

### Algorithm
**Random Forest Classifier** — an ensemble of 100 decision trees that each vote on the threat class. The majority vote wins, giving a stable, well-calibrated prediction.

### Features (5 behavior-derived inputs)

| Feature | Description | Example |
|---|---|---|
| `dest_port` | Which port was targeted | 22 (SSH), 80 (HTTP), 3306 (MySQL) |
| `behavior_count` | Total number of attack signals detected | 3 signals = more suspicious |
| `has_brute` | Was brute-force attempted? | 1 = yes, 0 = no |
| `has_scan` | Was a port scan detected? | 1 = yes, 0 = no |
| `has_exploit` | Was a known exploit found (RCE, SQLi, XSS)? | 1 = yes, 0 = no |

> **Note:** `severity` is intentionally excluded — it is derived directly from `threat_level` (the prediction target), which would cause target leakage and artificially inflate accuracy to 100%.

### Target Labels

| Label | Meaning |
|---|---|
| `LOW` | Normal or barely suspicious traffic |
| `MEDIUM` | Mildly suspicious, worth watching |
| `HIGH` | Active attack — brute force, scanning, flood |
| `CRITICAL` | Serious exploit attempt — RCE, SQLi, path traversal |

### Training Configuration

| Setting | Value | Rationale |
|---|---|---|
| Split | 80% train / 20% test | Standard industry split |
| Stratified | ✅ Yes | Preserves class balance in both splits |
| `n_estimators` | 100 | Stable ensemble, low variance |
| `max_depth` | None | Trees grow until leaves are pure |
| `max_features` | `sqrt` | Standard RF default, prevents correlation |
| `class_weight` | `balanced` | Handles the HIGH class dominance |

---

## 📊 Accuracy Results

Evaluated on **9,989 held-out records** (20% stratified split from 49,942 total real attack records):

| Class | Precision | Recall | F1-Score | Support |
|---|---|---|---|---|
| HIGH | 1.00 | 1.00 | 1.00 | 8,914 |
| CRITICAL | 0.97 | 0.99 | 0.98 | 866 |
| LOW | 0.93 | 0.94 | 0.94 | 208 |
| **Overall** | | | **99.37%** | 9,989 |

### Dataset Class Distribution (49,942 records)

| Class | Records | % |
|---|---|---|
| HIGH | 44,566 | 89.24% |
| CRITICAL | 4,328 | 8.67% |
| LOW | 1,043 | 2.09% |
| MEDIUM | 5 | 0.01% |

### Why High Accuracy is Genuine
Training data was labeled by the deterministic rule engine — the same rules that produce the behavior features the ML model trains on. Because the mapping is consistent, the model learns it reliably. Accuracy is validated on a **held-out test set the model never saw during training** with `stratify=y` to ensure unbiased evaluation.

### Honest Limitation
MEDIUM has only 5 records (0.01%). MEDIUM classification metrics are not statistically meaningful. In production, collecting more borderline traffic would address this — a real class imbalance challenge common in security ML.

---

## 🔍 Detection Rules (12 Types)

| Rule | Trigger | Severity |
|---|---|---|
| `PORT_SCAN` | 15+ unique ports hit or 5+ sequential ports in 2 min | HIGH |
| `FLOOD_ATTACK` | 15 connections in <1.8s, or SYN ratio >85% | HIGH |
| `BRUTE_FORCE` | 6+ auth-port attempts in <45s | HIGH |
| `SQL_INJECTION` | UNION SELECT, OR 1=1, SLEEP(), time-based blind | CRITICAL |
| `XSS_ATTACK` | `<script>`, `onerror=`, `javascript:`, `data:text/html` | CRITICAL |
| `PATH_TRAVERSAL` | `../` x3, `%2e%2e`, `/etc/passwd`, Windows system32 | CRITICAL |
| `COMMAND_INJECTION` | `;rm -rf`, `\| cat`, `` `whoami` ``, `$(id)` | CRITICAL |
| `LOG4J_RCE` | `${jndi:ldap://...}` and obfuscated variants | CRITICAL |
| `ATTACK_TOOL_FINGERPRINT` | nmap, sqlmap, nikto, metasploit, cobaltstrike | HIGH |
| `BENIGN_BOT_CRAWLER` | Googlebot, Bingbot, UptimeRobot | LOW/MEDIUM |
| `BANNER_GRAB` | Small probe payloads on service ports | MEDIUM |
| `PAYLOAD_ANOMALY` | Shannon entropy > 7.6 (encrypted/obfuscated payload) | MEDIUM |

---

## 🗂️ Project Structure

```
honeypot/
├── ai/
│   ├── ai_detection_logic.py  # Hybrid detection engine (rules + ML)
│   ├── ml.py                  # Random Forest trainer
│   ├── ml.pkl                 # Trained model (49,942 records)
│   └── check_accuracy.py      # Evaluates model on held-out DB records
├── services/
│   ├── fake_services.py       # Fake SSH / HTTP / FTP servers
│   ├── fake_ports_open.py     # Makes 65k ports appear open
│   └── honeytokens.py         # Planted fake credentials as bait
├── database/
│   ├── db_handler.py          # WAL-queue SQLite writer (non-blocking)
│   ├── db_tools.py            # Read-only DB viewer / stats
│   └── clean_db.py            # Deduplication utility
├── infra/
│   ├── settings.py            # Central config (paths, ports, thresholds)
│   ├── sniffer.py             # Ghost sensor across all 65k ports
│   └── rate_limiter.py        # Token bucket anti-DDoS filter
├── app/
│   └── main.py                # Entry point — starts all services
└── requirements.txt
```

---

## ⚙️ Installation & Usage

```bash
# 1. Clone the repo
git clone https://github.com/Mihir4U-avi/Adaptive-Honeypot.git
cd Adaptive-Honeypot

# 2. Create virtual environment and install dependencies
python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # Linux/Mac
pip install -r requirements.txt

# 3. Start the honeypot (attracts and records real attacks)
python app/main.py

# 4. View attack statistics
python database/db_tools.py

# 5. Retrain the ML model on new data
python ai/ml.py

# 6. Evaluate model accuracy (runs against real DB records)
python ai/check_accuracy.py

# 7. Remove duplicate records
python database/clean_db.py
```

---

## 🗄️ Database Schema

### `connection_logs`
Every individual attack event.

| Column | Description |
|---|---|
| `timestamp` | When the connection happened |
| `src_ip` | Attacker IP address |
| `dest_port` | Port they targeted |
| `threat_level` | CRITICAL / HIGH / MEDIUM / LOW |
| `behaviors` | Comma-separated detected attack signals |
| `severity` | Numeric score (0–10) |

### `attacker_summary`
Per-IP reputation profile (one row per attacker).

| Column | Description |
|---|---|
| `src_ip` | Attacker IP |
| `total_connections` | Total hits on the honeypot |
| `critical_count` | Number of CRITICAL-level attacks |
| `reputation_score` | 0–100 composite risk score |

### `ml_feature_store`
Real-time sliding window metrics.

| Column | Description |
|---|---|
| `conn_rate` | Connection rate from this IP (last 120s) |
| `unique_ports` | Distinct ports targeted |
| `syn_ratio` | % of packets that are SYN-only |
| `entropy` | Shannon entropy of Layer-7 payload |
| `label` | Threat label |

---

## 🧩 Key Engineering Concepts

| Concept | Where |
|---|---|
| **Honeypot / deception technology** | `services/` |
| **Real-time hybrid threat detection** | `ai/ai_detection_logic.py` |
| **Random Forest + feature engineering** | `ai/ml.py` |
| **Production-grade regex signatures** | `_compile_regex_signatures()` in detection engine |
| **SQLite WAL non-blocking write queue** | `DatabaseHandler._background_writer()` |
| **Token bucket rate limiter** | `infra/rate_limiter.py` |
| **Ghost port sensor (selector sockets)** | `infra/sniffer.py` |
| **Honeytoken / credential baiting** | `services/honeytokens.py` |
| **Data deduplication** | `database/clean_db.py` |
| **Stratified train/test split** | `ai/ml.py` — `stratify=y` 80/20 |

---

## 📋 Requirements

```
scikit-learn
numpy
flask (or fastapi for dashboard)
sqlite3 (stdlib)
```

Full list: [`requirements.txt`](requirements.txt)

---

*Built as a college final project demonstrating a fully functional, self-learning honeypot combining rule-based cybersecurity detection with machine learning classification.*
