"""
db_tools.py  —  Unified Honeypot Database Viewer & Exporter
===========================================================
Shows the contents of honeypot.db in terminal, or exports to CSV.

Usage:
  python database/db_tools.py               # show last 50 events + summary
  python database/db_tools.py --all         # show all events
  python database/db_tools.py --attackers   # show attacker summary
  python database/db_tools.py --export      # export database to CSV
"""
import os, sys, sqlite3, argparse, json, csv, datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path: sys.path.insert(0, BASE_DIR)
DB_PATH = os.path.join(BASE_DIR, "database", "honeypot.db")
EXPORT_DIR = os.path.join(BASE_DIR, "database", "exports")

RED, YELLOW, GREEN, CYAN, BOLD, RESET = "\033[91m", "\033[93m", "\033[92m", "\033[96m", "\033[1m", "\033[0m"
THREAT_COLOUR = {"CRITICAL": RED, "HIGH": YELLOW, "MEDIUM": CYAN, "LOW": GREEN}

def colour_threat(level): return f"{THREAT_COLOUR.get(level.upper(), '')}{level}{RESET}"

def check_db():
    if not os.path.exists(DB_PATH):
        print(f"\n{RED}[-] Database not found: {DB_PATH}{RESET}\n[!] Run honeypot first.")
        sys.exit(1)

def print_banner(title):
    print(f"\n{BOLD}{'='*72}\n  {title}\n{'='*72}{RESET}")

def show_overview():
    with sqlite3.connect(DB_PATH) as conn:
        total = conn.execute("SELECT COUNT(*) FROM connection_logs").fetchone()[0]
        crit = conn.execute("SELECT COUNT(*) FROM connection_logs WHERE threat_level='CRITICAL'").fetchone()[0]
    print_banner("DATABASE OVERVIEW")
    print(f"  Total events     : {BOLD}{total:,}{RESET}\n  {RED}CRITICAL{RESET}         : {crit:,}")

def show_events(limit=50):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT timestamp, src_ip, dest_port, tier, threat_level, behaviors FROM connection_logs ORDER BY epoch DESC LIMIT ?", (limit,)).fetchall()
    print_banner(f"LAST {limit} EVENTS")
    print(f"  {'TIMESTAMP':<22} {'SRC IP':<18} {'PORT':<8} {'THREAT':<12} BEHAVIORS")
    for r in rows:
        beh = r["behaviors"][:32] + "..." if len(r["behaviors"]) > 35 else r["behaviors"]
        print(f"  {r['timestamp']:<22} {r['src_ip']:<18} {r['dest_port']:<8} {colour_threat(r['threat_level']):<22} {beh}")

def show_attackers():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT src_ip, total_connections, critical_count, reputation_score FROM attacker_summary ORDER BY reputation_score DESC").fetchall()
    print_banner("ATTACKER SUMMARY")
    for r in rows:
        rep = r["reputation_score"]
        col = RED if rep >= 70 else YELLOW if rep >= 40 else GREEN
        print(f"  {r['src_ip']:<18} Conn: {r['total_connections']:<5} Crit: {r['critical_count']:<5} Rep: {col}{rep}{RESET}")

def export_db():
    os.makedirs(EXPORT_DIR, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_file = os.path.join(EXPORT_DIR, f"connection_logs_{ts}.csv")
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM connection_logs").fetchall()
        if not rows: return
        with open(out_file, "w", newline="", encoding="utf-8") as f:
            cw = csv.writer(f)
            cw.writerow(rows[0].keys())
            for r in rows: cw.writerow(list(r))
    print(f"[+] Exported {len(rows)} rows to {out_file}")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--all", action="store_true")
    p.add_argument("--attackers", action="store_true")
    p.add_argument("--export", action="store_true")
    args = p.parse_args()
    check_db()
    if args.export: export_db()
    elif args.attackers: show_attackers()
    else:
        show_overview()
        show_events(limit=99999 if args.all else 50)
