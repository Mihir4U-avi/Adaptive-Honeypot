# ── Standard Library ─────────────────────────────────────────────────────────
import datetime
import os
import sys
from typing import List

# ── Path Setup ────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

# ── Local Imports ─────────────────────────────────────────────────────────────
from database.db_handler import DatabaseHandler



def log_connection(ip: str, port: int, tier: str, threat_level: str,
                   profile: str, behaviors: List[str]):
    """
    Single entry point for all honeypot connection logging.

    Writes to:
      1. SQLite database  (database/honeypot.db)   — structured, SIEM-queryable
      2. Flat-file backup (database/honeypot_phase2_full.log) — human-readable
      3. Syslog + Webhook (if configured)          — enterprise SIEM integration
      4. CLI stdout        (CRITICAL/HIGH only)     — live monitoring
    """
    timestamp    = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    behavior_str = ", ".join(behaviors) if behaviors else "none"

    # 1. Database + flat-file (always)
    DatabaseHandler.insert_log(
        timestamp    = timestamp,
        ip           = ip,
        port         = port,
        tier         = tier,
        threat_level = threat_level,
        profile      = profile,
        behavior_str = behavior_str,
    )

    # 2. SIEM / Webhook alerting removed

    # 3. Live CLI Monitor — colored terminal output
    if threat_level == "CRITICAL":
        print(f"\033[91m[CRITICAL]\033[0m {timestamp} | {ip} → :{port} | {behavior_str}")
    elif threat_level == "HIGH":
        print(f"\033[93m[HIGH]\033[0m     {timestamp} | {ip} → :{port} | {behavior_str}")
    elif threat_level == "MEDIUM":
        print(f"\033[94m[MEDIUM]\033[0m   {timestamp} | {ip} → :{port} | {behavior_str}")
    else:  # LOW or NONE
        print(f"\033[92m[{threat_level.upper()}]\033[0m      {timestamp} | {ip} → :{port} | {behavior_str}")
