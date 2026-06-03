"""
clean_db.py — One-shot database duplicate remover.
Run this once to clean all 3 tables in honeypot.db.

Usage:  python database/clean_db.py
"""
import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH  = os.path.join(BASE_DIR, "database", "honeypot.db")

def clean():
    print("=" * 50)
    print(" 🧹 HONEYPOT DATABASE CLEANER")
    print("=" * 50)

    conn = sqlite3.connect(DB_PATH)

    # ── 1. connection_logs ────────────────────────────────────────────────────
    # A duplicate = same timestamp, same IP, same port, same threat, same behaviors
    before = conn.execute("SELECT COUNT(*) FROM connection_logs").fetchone()[0]

    conn.execute("""
        DELETE FROM connection_logs
        WHERE id NOT IN (
            SELECT MIN(id)
            FROM connection_logs
            GROUP BY timestamp, src_ip, dest_port, threat_level, behaviors
        )
    """)

    after = conn.execute("SELECT COUNT(*) FROM connection_logs").fetchone()[0]
    print(f"[connection_logs]  {before:,} → {after:,}  (removed {before - after:,} duplicates)")

    # ── 2. ml_feature_store ───────────────────────────────────────────────────
    before2 = conn.execute("SELECT COUNT(*) FROM ml_feature_store").fetchone()[0]

    conn.execute("""
        DELETE FROM ml_feature_store
        WHERE rowid NOT IN (
            SELECT MIN(rowid)
            FROM ml_feature_store
            GROUP BY conn_rate, unique_ports, syn_ratio, payload_len,
                     entropy, auth_attempts, bot_ua, label
        )
    """)

    after2 = conn.execute("SELECT COUNT(*) FROM ml_feature_store").fetchone()[0]
    print(f"[ml_feature_store] {before2:,} → {after2:,}  (removed {before2 - after2:,} duplicates)")

    # ── 3. Rebuild attacker_summary cleanly from connection_logs ─────────────
    # Rather than trying to de-dup the summary, just rebuild it from scratch
    # based on the now-clean connection_logs table.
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

    print(f"[attacker_summary] Rebuilt cleanly from {len(rows)} unique attacker IPs.")

    # ── 4. Reclaim disk space freed by the deletions ──────────────────────────
    # VACUUM cannot run inside a transaction, so commit + close first,
    # then reopen with autocommit (isolation_level=None) to run it.
    conn.commit()
    conn.close()

    vac_conn = sqlite3.connect(DB_PATH, isolation_level=None)
    vac_conn.execute("VACUUM")
    vac_conn.close()

    print("\n[+] All done — database is clean!")

if __name__ == "__main__":
    clean()
