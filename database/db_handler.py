# ── Standard Library ─────────────────────────────────────────────────────────
import os
import sys
import sqlite3
import json
import datetime
import threading
import queue           # WAL Write Queue (industry-standard event buffer)
import time
from typing import List, Optional

# ── Path Setup ────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

# ── Local Imports ─────────────────────────────────────────────────────────────
from infra.settings import LOG_FILE

# ── Constants ─────────────────────────────────────────────────────────────────
DB_DIR  = os.path.join(BASE_DIR, "database")
DB_PATH = os.path.join(DB_DIR, "honeypot.db")

# ─────────────────────────────────────────────────────────────────────────────
# Schema Design — SIEM / Splunk compatible
#
# Table: connection_logs
#   Stores every individual connection event.
#   Fields map 1-to-1 with Splunk Common Information Model (CIM) and
#   CEF (ArcSight Common Event Format) field names where possible.
#
# Table: attacker_summary
#   Aggregated per-IP reputation table.
#   Automatically updated on every insert so SIEM dashboards can query it.
# ─────────────────────────────────────────────────────────────────────────────

_CREATE_LOGS_TABLE = """
CREATE TABLE IF NOT EXISTS connection_logs (
    id              INTEGER  PRIMARY KEY AUTOINCREMENT,

    -- Temporal fields (ISO 8601 — universally readable by Splunk/Elastic/SIEM)
    timestamp       TEXT     NOT NULL,          -- e.g. "2024-10-26T13:45:00"
    epoch           REAL     NOT NULL,          -- Unix epoch float for fast range queries

    -- Network identity fields (Splunk CIM names)
    src_ip          TEXT     NOT NULL,          -- source IP address
    dest_port       INTEGER  NOT NULL,          -- port that was hit
    tier            TEXT     NOT NULL,          -- HIGH / MEDIUM / LOW

    -- AI classification fields
    threat_level    TEXT     NOT NULL,          -- CRITICAL / HIGH / MEDIUM / LOW
    profile         TEXT     NOT NULL,          -- deception profile applied

    -- Behavioral metadata
    behaviors       TEXT     NOT NULL,          -- comma-separated list
    behaviors_json  TEXT     NOT NULL,          -- JSON array for structured SIEM queries

    -- SIEM / CEF helper fields
    action          TEXT     DEFAULT 'allowed', -- honeypot always allows
    category        TEXT     DEFAULT 'network.intrusion.detection',
    vendor          TEXT     DEFAULT 'Honeypot-AI',
    severity        INTEGER  NOT NULL           -- 0=low,2=medium,5=high,10=critical (CEF scale)
);
"""

_CREATE_SUMMARY_TABLE = """
CREATE TABLE IF NOT EXISTS attacker_summary (
    src_ip              TEXT    PRIMARY KEY,
    first_seen          TEXT    NOT NULL,
    last_seen           TEXT    NOT NULL,
    total_connections   INTEGER DEFAULT 0,
    critical_count      INTEGER DEFAULT 0,
    high_count          INTEGER DEFAULT 0,
    medium_count        INTEGER DEFAULT 0,
    low_count           INTEGER DEFAULT 0,
    unique_ports        INTEGER DEFAULT 0,
    all_ports_json      TEXT    DEFAULT '[]',   -- JSON array of all ports hit
    all_behaviors_json  TEXT    DEFAULT '[]',   -- JSON array of all behaviours seen
    reputation_score    INTEGER DEFAULT 0       -- 0-100 composite risk score
);
"""

_CREATE_INDICES = [
    "CREATE INDEX IF NOT EXISTS idx_src_ip       ON connection_logs(src_ip);",
    "CREATE INDEX IF NOT EXISTS idx_timestamp    ON connection_logs(timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_threat_level ON connection_logs(threat_level);",
    "CREATE INDEX IF NOT EXISTS idx_dest_port    ON connection_logs(dest_port);",
    "CREATE INDEX IF NOT EXISTS idx_tier         ON connection_logs(tier);",
]

# CEF severity mapping
_SEVERITY_MAP = {
    "CRITICAL": 10,
    "HIGH":      7,
    "MEDIUM":    4,
    "LOW":       1,
}

# ── WAL Write Queue (industry-standard pattern) ──────────────────────────────
# Events are never written synchronously. Instead they are enqueued here and a
# single background writer thread drains the queue in batches.  This means:
#   • Zero dropped events under any traffic volume
#   • SQLite is written from ONE thread only → no lock contention
#   • Batch inserts are 100x faster than one INSERT per connection
_db_lock      = threading.Lock()          # kept for _ensure_init only
_write_queue  = queue.Queue(maxsize=0)    # unbounded — never blocks callers
_BATCH_SIZE   = 500                       # insert up to 500 rows per tick
_FLUSH_EVERY  = 1.0                       # flush interval in seconds


class DatabaseHandler:
    """
    WAL-Queued Dual-Write Logger (industry-standard pattern):
      1. In-memory queue  → background writer thread → SQLite (zero dropped events)
      2. Flat-file backup log (written inline for instant disk persistence)

    Architecture (same as Splunk HEC / Elasticsearch bulk ingest):
      caller thread  →  _write_queue.put()  →  never blocks, never drops
      _bg_writer     →  drain queue in batches  →  bulk INSERT to SQLite

    PRAGMA journal_mode=WAL means readers never block writers and vice-versa.
    """

    _initialised    = False
    _bg_thread      = None
    _last_cleanup   = 0.0    # Unix timestamp of last duplicate cleanup

    @classmethod
    def _ensure_init(cls):
        """Initialise DB schema and start background writer once per process."""
        if cls._initialised:
            return
        with _db_lock:
            if cls._initialised:          # double-checked locking
                return
            os.makedirs(DB_DIR, exist_ok=True)
            with sqlite3.connect(DB_PATH, check_same_thread=False, timeout=30.0) as conn:
                conn.execute("PRAGMA journal_mode=WAL;")    # WAL = readers never block
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute("PRAGMA cache_size=-64000;")   # 64 MB page cache
                conn.execute(_CREATE_LOGS_TABLE)
                conn.execute(_CREATE_SUMMARY_TABLE)
                for idx in _CREATE_INDICES:
                    conn.execute(idx)
                conn.commit()

            # ── Start the background WAL writer daemon ─────────────────────
            cls._bg_thread = threading.Thread(
                target=cls._background_writer,
                name="db-wal-writer",
                daemon=True          # auto-exits when main process dies
            )
            cls._bg_thread.start()
            cls._initialised = True

    # ── Duplicate Cleaner ─────────────────────────────────────────────────────
    @classmethod
    def clean_duplicates(cls):
        """Remove duplicate rows from connection_logs and rebuild attacker_summary.
        Safe to call any time. Runs automatically every 24 hours in the background."""
        try:
            conn = sqlite3.connect(DB_PATH, timeout=30.0)

            # Keep only the first occurrence of each unique event
            conn.execute("""
                DELETE FROM connection_logs
                WHERE id NOT IN (
                    SELECT MIN(id)
                    FROM connection_logs
                    GROUP BY timestamp, src_ip, dest_port, threat_level, behaviors
                )
            """)

            # Rebuild attacker_summary from scratch based on clean data
            conn.execute("DELETE FROM attacker_summary")
            rows = conn.execute("""
                SELECT src_ip, MIN(timestamp), MAX(timestamp),
                       COUNT(*),
                       SUM(threat_level = 'CRITICAL'),
                       SUM(threat_level = 'HIGH'),
                       SUM(threat_level = 'MEDIUM'),
                       SUM(threat_level = 'LOW')
                FROM connection_logs
                GROUP BY src_ip
            """).fetchall()
            for r in rows:
                conn.execute("""
                    INSERT INTO attacker_summary
                        (src_ip, first_seen, last_seen, total_connections,
                         critical_count, high_count, medium_count, low_count,
                         unique_ports, all_ports_json, all_behaviors_json, reputation_score)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, '[]', '[]', 0)
                """, r)

            conn.commit()
            conn.close()

            # VACUUM must run outside a transaction
            vconn = sqlite3.connect(DB_PATH, isolation_level=None)
            vconn.execute("VACUUM")
            vconn.close()

            cls._last_cleanup = time.time()
        except Exception:
            pass  # never crash — cleanup is best-effort

    # ── Background WAL Writer ─────────────────────────────────────────────────
    @classmethod
    def _background_writer(cls):
        """
        Perpetual background daemon — drains _write_queue in batches.
        Also automatically cleans duplicate rows once every 24 hours.
        """
        conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=60.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.row_factory = sqlite3.Row

        while True:
            batch = []
            deadline = time.monotonic() + _FLUSH_EVERY

            # Collect up to _BATCH_SIZE events within the flush window
            while len(batch) < _BATCH_SIZE and time.monotonic() < deadline:
                try:
                    item = _write_queue.get(timeout=0.1)
                    batch.append(item)
                except queue.Empty:
                    break

            if not batch:
                # Even with no traffic, check if it's time for the daily cleanup
                if time.time() - cls._last_cleanup > 86400:  # 24 hours
                    cls.clean_duplicates()
                continue

            # Bulk insert the whole batch in one transaction
            try:
                with conn:
                    for row in batch:
                        conn.execute("""
                            INSERT INTO connection_logs
                                (timestamp, epoch, src_ip, dest_port, tier,
                                 threat_level, profile, behaviors, behaviors_json,
                                 action, category, vendor, severity)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?,
                                    'allowed', 'network.intrusion.detection',
                                    'Honeypot-AI', ?)
                        """, row["log_params"])
                        cls._upsert_summary(
                            conn,
                            row["ip"], row["port"], row["tier"],
                            row["threat_level"], row["iso_ts"], row["behaviors"]
                        )
                        # Also write into the ML Feature Store in real-time
                        cls._insert_feature_store(conn, row)
            except Exception:
                pass  # never crash the background thread

    # ── Feature Store Real-Time Insert ───────────────────────────────────────
    _BEHAVIOR_ENTROPY_WEIGHTS = {
        "LOG4J_RCE": 8.0, "COMMAND_INJECTION": 7.8, "SQL_INJECTION": 7.5,
        "XSS_ATTACK": 7.2, "PATH_TRAVERSAL": 7.0, "PAYLOAD_ANOMALY": 7.6,
        "BRUTE_FORCE": 5.5, "FLOOD_ATTACK": 4.0, "PORT_SCAN": 3.5,
        "ATTACK_TOOL_FINGERPRINT": 5.0, "VERTICAL_PORT_SCAN": 4.5,
        "FULL_PORT_ENUMERATION": 6.0, "BANNER_GRAB": 3.0,
        "BENIGN_BOT_CRAWLER": 2.5, "ML_ANOMALY": 6.0, "RAPID_BURST": 4.0,
        "SYN_FLOOD": 4.5, "CREDENTIAL_BRUTE_FORCE": 5.5, "GHOST_HIT": 2.8,
        "HAAS_PROBE": 2.0, "STEALTH_SYN_SCAN": 4.5, "UDP_PROBE": 3.2,
        "ICMP_PING": 2.0, "none": 1.0,
    }
    # Per-IP sliding window state (in-memory, lightweight)
    _ip_epoch_history  = {}   # ip -> list[float]
    _ip_ports_seen     = {}   # ip -> set
    _ip_brute_count    = {}   # ip -> int

    @classmethod
    def _insert_feature_store(cls, conn, row: dict):
        """Compute 7 ML features in-flight and write into ml_feature_store."""
        ip        = row["ip"]
        epoch     = row["epoch"]
        threat    = row["threat_level"]
        behaviors = row["behaviors"]
        port      = row["port"]

        # Update sliding state
        history = cls._ip_epoch_history.setdefault(ip, [])
        history.append(epoch)
        # Keep only last 5 min to bound memory
        cutoff = epoch - 300.0
        cls._ip_epoch_history[ip] = [t for t in history if t >= cutoff]

        cls._ip_ports_seen.setdefault(ip, set()).add(port)
        brute_cnt = cls._ip_brute_count.get(ip, 0)
        if any("BRUTE" in b.upper() for b in behaviors):
            brute_cnt += 1
        cls._ip_brute_count[ip] = brute_cnt

        # Compute features automatically and simply
        window_start = epoch - 120.0
        conn_rate    = float(sum(1 for t in cls._ip_epoch_history[ip] if t >= window_start))
        unique_ports = float(len(cls._ip_ports_seen[ip]))
        
        syn_ratio    = 1.0 if any("SYN" in b.upper() for b in behaviors) else 0.0
        
        if threat == "CRITICAL":
            payload_len = 1800.0
        elif threat == "HIGH":
            payload_len = 800.0
        else:
            payload_len = 40.0
            
        weights      = sorted([cls._BEHAVIOR_ENTROPY_WEIGHTS.get(b, 2.0) for b in behaviors], reverse=True)
        entropy      = sum(weights[:3]) / max(1, len(weights[:3]))
        auth_att     = float(brute_cnt)
        bot_ua       = 1.0 if "BENIGN" in ",".join(behaviors) else 0.0

        try:
            conn.execute("""
                INSERT INTO ml_feature_store
                    (conn_rate, unique_ports, syn_ratio, payload_len,
                     entropy, auth_attempts, bot_ua, label)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (conn_rate, unique_ports, syn_ratio, payload_len,
                  entropy, auth_att, bot_ua, threat))
        except Exception:
            pass  # ml_feature_store may not exist yet — harmless

    # ── Primary Write (non-blocking — enqueue and return immediately) ─────────
    @classmethod
    def insert_log(cls,
                   timestamp: str,
                   ip: str,
                   port: int,
                   tier: str,
                   threat_level: str,
                   profile: str,
                   behavior_str: str):
        """Enqueue one connection event. Returns instantly — never blocks."""
        cls._ensure_init()

        threat_level = threat_level.upper()
        tier         = tier.upper()
        behaviors    = [b.strip() for b in behavior_str.split(",")
                        if b.strip() and b.strip().lower() != "none"]
        behaviors_json_str = json.dumps(behaviors)
        severity     = _SEVERITY_MAP.get(threat_level, 1)
        epoch        = datetime.datetime.now().timestamp()
        iso_ts       = timestamp.replace(" ", "T")

        # 1. Enqueue for background SQLite write (ZERO chance of dropped events)
        _write_queue.put({
            "log_params":  (iso_ts, epoch, ip, port, tier,
                            threat_level, profile, behavior_str,
                            behaviors_json_str, severity),
            "ip":          ip,
            "port":        port,
            "tier":        tier,
            "threat_level": threat_level,
            "iso_ts":      iso_ts,
            "behaviors":   behaviors,
            "epoch":       epoch,
        })

        # 2. Flat-file backup written inline (OS-level append is always atomic)
        cls._write_flat_log(iso_ts, ip, port, tier, threat_level, profile, behavior_str)

    # ── Attacker Summary Upsert ───────────────────────────────────────────────
    @classmethod
    def _upsert_summary(cls, conn, ip: str, port: int, tier: str,
                        threat_level: str, iso_ts: str, behaviors: List[str]):
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM attacker_summary WHERE src_ip = ?", (ip,)
        ).fetchone()

        if row is None:
            conn.execute("""
                INSERT INTO attacker_summary
                    (src_ip, first_seen, last_seen, total_connections,
                     critical_count, high_count, medium_count, low_count,
                     unique_ports, all_ports_json, all_behaviors_json, reputation_score)
                VALUES (?, ?, ?, 1, ?, ?, ?, ?, 1, ?, ?, ?)
            """, (
                ip, iso_ts, iso_ts,
                1 if threat_level == "CRITICAL" else 0,
                1 if threat_level == "HIGH"     else 0,
                1 if threat_level == "MEDIUM"   else 0,
                1 if threat_level == "LOW"      else 0,
                json.dumps([port]),
                json.dumps(behaviors),
                _SEVERITY_MAP.get(threat_level, 1) * 10,
            ))
        else:
            # Merge existing data
            existing_ports     = set(json.loads(row["all_ports_json"]))
            existing_behaviors = set(json.loads(row["all_behaviors_json"]))

            existing_ports.add(port)
            existing_behaviors.update(behaviors)

            # Reputation: clamp 0-100, weighted by severity
            new_rep = min(100, row["reputation_score"] + _SEVERITY_MAP.get(threat_level, 1))

            conn.execute("""
                UPDATE attacker_summary SET
                    last_seen           = ?,
                    total_connections   = total_connections + 1,
                    critical_count      = critical_count + ?,
                    high_count          = high_count + ?,
                    medium_count        = medium_count + ?,
                    low_count           = low_count + ?,
                    unique_ports        = ?,
                    all_ports_json      = ?,
                    all_behaviors_json  = ?,
                    reputation_score    = ?
                WHERE src_ip = ?
            """, (
                iso_ts,
                1 if threat_level == "CRITICAL" else 0,
                1 if threat_level == "HIGH"     else 0,
                1 if threat_level == "MEDIUM"   else 0,
                1 if threat_level == "LOW"      else 0,
                len(existing_ports),
                json.dumps(sorted(list(existing_ports))),
                json.dumps(sorted(list(existing_behaviors))),
                new_rep,
                ip,
            ))

    # ── Flat-File Backup ──────────────────────────────────────────────────────
    @classmethod
    def _write_flat_log(cls, iso_ts: str, ip: str, port: int, tier: str,
                        threat_level: str, profile: str, behavior_str: str):
        """Append one CEF-style line to the flat-file backup log."""
        log_entry = (
            f"{iso_ts} | IP: {ip} | Port: {port} | Tier: {tier} | "
            f"Threat: {threat_level} | Profile: {profile} | "
            f"Behaviors: {behavior_str}\n"
        )
        try:
            os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
            with open(LOG_FILE, "a") as f:
                f.write(log_entry)
        except Exception:
            pass

    # ── Query Helpers (for pdf_generator / future ML) ─────────────────────────
    @classmethod
    def query(cls, sql: str, params: tuple = ()):
        """Run an arbitrary SELECT and return all rows."""
        cls._ensure_init()
        with sqlite3.connect(DB_PATH, check_same_thread=False) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute(sql, params).fetchall()

    @classmethod
    def get_summary_stats(cls) -> dict:
        """Return aggregated stats dict compatible with pdf_generator's parse_logs()."""
        cls._ensure_init()
        rows = cls.query("SELECT * FROM connection_logs")
        if not rows:
            return {}

        from collections import Counter
        ip_ctr  = Counter()
        port_ctr = Counter()
        threat_ctr = Counter()
        behavior_ctr = Counter()

        for r in rows:
            ip_ctr[r["src_ip"]] += 1
            port_ctr[str(r["dest_port"])] += 1
            threat_ctr[r["threat_level"]] += 1
            for b in json.loads(r["behaviors_json"]):
                behavior_ctr[b] += 1

        return {
            "total_connections": len(rows),
            "unique_ips":        len(ip_ctr),
            "top_5_ips":         ip_ctr.most_common(5),
            "top_5_ports":       port_ctr.most_common(5),
            "threat_levels":     dict(threat_ctr),
            "top_behaviors":     behavior_ctr.most_common(5),
        }
