import random
import threading
import time
import os
import sys

# Attempt to increase operating system file limits for thousands of sockets (Linux/Mac)
try:
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    # Set to max allowed by OS (usually 65535 or 1048576)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
except Exception:
    pass

# Adding the project root to sys.path so it works seamlessly from command line
sys.path.insert(0, os.path.abspath(os.path.dirname(os.path.dirname(__file__))))

from infra.settings import HIGH_TIER_PORTS, MEDIUM_TIER_PORTS, UDP_PORTS, LOG_FILE
from ai.ai_detection_logic import AIDetectionEngine
from services.fake_services import DeceptionServiceEngine

# Import unified port manager
from services.port_manager import start_listener
from infra.server import handle_udp_dns, handle_udp_ntp, handle_udp_snmp
from infra.sniffer import GlobalSniffer

def print_banner():
    banner = """
    ╔═══════════════════════════════════════════════════════════╗
    ║                                                           ║
    ║        AI-Enhanced Adaptive Honeypot - ENTERPRISE         ║
    ║           Research-Grade Deception Platform               ║
    ║                                                           ║
    ║    HIGH INTERACTION : SSH/Telnet Shell Traps              ║
    ║    ACTIVE LISTENERS : Top 1000 + 500 Medium Ports         ║
    ║    GHOST SNIFFER    : All 65,535 Ports (No Admin)         ║
    ║    AI ENGINE        : 15-Rule Heuristic + Tool Detection  ║
    ║    SIEM READY       : Syslog / Webhook / CEF              ║
    ║    RATE LIMITER     : Token Bucket Anti-DDoS              ║
    ║                                                           ║
    ╚═══════════════════════════════════════════════════════════╝
    """
    print(banner)

def main():
    print_banner()
    
    print(f"[INFO] Enterprise Honeypot Initializing...\n")
    print("🚀 Starting all listeners in background...")
    print("Important [CRITICAL/HIGH] alerts will be shown here. All logs are silently piped to the database.\n")
    
    # Initialize Core Engines
    ai_engine = AIDetectionEngine()
    deception_engine = DeceptionServiceEngine()
    
    threads = []
    bound_ports = set()  # Track which ports have active listeners
    
    # ── Phase 1: Start High-Tier Listeners ────────────────────────────────
    print(f"[STARTING] Initializing Top 1000 Listeners (Full Deception + Interactive Shell)...")
    for port in HIGH_TIER_PORTS:
        try:
            thread = threading.Thread(
                target=start_listener,
                args=(port, "HIGH", ai_engine, deception_engine),
                daemon=True
            )
            thread.start()
            threads.append(thread)
            bound_ports.add(port)
        except Exception:
            pass # Skip busy ports
        
    # ── Phase 2: Start Medium-Tier Listeners ──────────────────────────────
    print(f"[STARTING] Sampling 500 ports for Medium-Tier Deception...")
    try:
        medium_sample = random.sample([p for p in MEDIUM_TIER_PORTS if p < 65535], 500)
        for port in medium_sample:
            try:
                thread = threading.Thread(
                    target=start_listener,
                    args=(port, "MEDIUM", ai_engine, deception_engine),
                    daemon=True
                )
                thread.start()
                threads.append(thread)
                bound_ports.add(port)
            except Exception:
                pass
    except Exception as e:
        print(f"[-] Could not start medium tier: {e}")
    
    # ── Phase 3: Start UDP Listeners ──────────────────────────────────────
    for udp_port in UDP_PORTS:
        try:
            if udp_port == 53:
                thread = threading.Thread(target=handle_udp_dns, args=(udp_port,), daemon=True)
            elif udp_port == 123:
                thread = threading.Thread(target=handle_udp_ntp, args=(udp_port,), daemon=True)
            else:
                thread = threading.Thread(target=handle_udp_snmp, args=(udp_port,), daemon=True)
            
            thread.start()
            threads.append(thread)
        except Exception:
            pass
    
    # ── Phase 4: Start Universal Raw Sniffer (covers ALL remaining ports) ──
    print(f"[STARTING] Booting Universal Raw Sniffer (Full Visibility Mode)...")
    try:
        sniffer = GlobalSniffer(ai_engine, excluded_ports=bound_ports)
        sniffer.start()
    except Exception as e:
        print(f"[-] Sniffer failed to start: {e}")

    print(f"\n[SUCCESS] ✅ High-Tier Listeners: ACTIVE ({len(HIGH_TIER_PORTS)} ports)")
    print(f"[SUCCESS] ✅ Medium-Tier Listeners: ACTIVE (500 sampled)")
    print(f"[SUCCESS] ✅ Universal Sniffer: ACTIVE (High Visibility Raw Mode)")
    print(f"[SUCCESS] ✅ AI Detection Engine: ACTIVE (15 rules + tool fingerprinting)")
    print(f"[SUCCESS] ✅ Rate Limiter: ACTIVE (anti-DDoS)")
    print(f"[SUCCESS] ✅ SIEM Pipeline: READY (configure in settings.py)")
    print(f"[LOG PATH] ✅ Logs piping to: {LOG_FILE}\n")
    print(f"{'─'*60}")
    print(f"  Waiting for attackers... (Ctrl+C to stop)")
    print(f"{'─'*60}\n")
    
    last_report_count = 0
    ENTRY_THRESHOLD = 1000  # Generate report after every 1000 entries
    
    # ML Auto-Trainer Tracker
    last_ml_check_connections = 0
    ml_timer_seconds = 0
    ML_CHECK_INTERVAL = 300  # Check traffic rate every 5 minutes
    ML_LOW_TRAFFIC_THRESHOLD = 100  # If < 100 connections in 5 mins, it considers it "Low Traffic"
    
    try:
        while True:
            time.sleep(1)
            current_connections = ai_engine.total_connections_handled
            
            # -----------------------------------------------------------------
            # 1. Automatic Threat Reporting Loop
            # -----------------------------------------------------------------
            if current_connections - last_report_count >= ENTRY_THRESHOLD:
                print(f"\n[*] Collected {ENTRY_THRESHOLD} new entries. Auto-generating Threat Report...")
                try:
                    import subprocess
                    report_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pdf_generator.py")
                    subprocess.Popen([sys.executable, report_script])
                    last_report_count = current_connections
                except Exception as e:
                    print(f"[-] Failed to launch pdf_generator.py: {e}")

            # -----------------------------------------------------------------
            # 2. Automatic ML Compiler Loop (Runs during low-traffic periods)
            # -----------------------------------------------------------------
            ml_timer_seconds += 1
            if ml_timer_seconds >= ML_CHECK_INTERVAL:
                connections_in_window = current_connections - last_ml_check_connections
                
                # Verify we actually have data to train on (>0 total connections)
                if connections_in_window < ML_LOW_TRAFFIC_THRESHOLD and current_connections > 0:
                    print("\n" + "="*60)
                    print(f"[🤖 AI ENGINE] Low traffic window detected ({connections_in_window} conns in {ML_CHECK_INTERVAL}s).")
                    print("[🤖 AI ENGINE] Automatically executing background Machine Learning Compilation...")
                    print("="*60)
                    try:
                        import subprocess
                        ml_script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ai", "ml.py")
                        subprocess.Popen([sys.executable, ml_script])
                    except Exception as e:
                        print(f"[-] Failed to trigger background ML compilation: {e}")
                    
                    # Cooldown: Wait 1 hour (-3600s) before attempting another compilation
                    ml_timer_seconds = -3600
                else:
                    # Traffic was high, simply reset the timer and check again in 5 minutes
                    ml_timer_seconds = 0
                    
                last_ml_check_connections = current_connections

    except KeyboardInterrupt:
        print("\n\n" + "="*60)
        print("🛑 Shutting down Honeypot...")
        print("="*60)
        
        if ai_engine.flagged_ips:
            print(f"\n📊 SESSION SUMMARY:")
            print(f"   Total IPs detected: {len(ai_engine.flagged_ips)}")
            print(f"   Total connections: {ai_engine.total_connections_handled}")
            print(f"   Unique Threats Detected: {', '.join(ai_engine.seen_threats)}")
        print("="*60 + "\n")

if __name__ == "__main__":
    main()
