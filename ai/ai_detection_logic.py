"""
================================================================================
Advanced AI Detection Logic Engine (Enterprise Grade)
================================================================================
Heuristic system for analyzing network connection patterns and payload data.

PRODUCTION-GRADE DETECTION RULES (TOP 12):
 1. PORT_SCAN               - Detects sequential or broad scans across multiple ports.
 2. FLOOD_ATTACK            - Detects SYN, UDP, or rapid burst connection floods.
 3. BRUTE_FORCE             - Detects repeated connection attempts on auth ports.
 4. SQL_INJECTION           - Detects common SQLi patterns (UNION, OR 1=1).
 5. XSS_ATTACK              - Detects cross-site scripting patterns (<script, onerror).
 6. PATH_TRAVERSAL          - Detects ../ and URL-encoded traversal attempts.
 7. COMMAND_INJECTION       - Detects shell execution attempts (; rm -rf, | cat).
 8. LOG4J_RCE               - Detects JNDI injection attempts for Log4Shell.
 9. ATTACK_TOOL_FINGERPRINT - Fingerprints Nmap, Masscan, Sqlmap, Nikto, etc.
10. BENIGN_BOT_CRAWLER      - Identifies known benign bots (Googlebot, Bingbot).
11. BANNER_GRAB             - Detects service fingerprinting via small payload grabs.
12. PAYLOAD_ANOMALY         - Detects high entropy payloads (encrypted/obfuscated).
================================================================================
"""

import os
import re
import math
import time
import pickle
import collections
import numpy as np


class AIDetectionEngine:
    """
    Core engine responsible for traffic feature extraction, heuristic rule matching,
    and Machine Learning-based false positive reduction.
    """

    def __init__(self):
        # ---------------------------------------------------------------------
        # STATE & METRIC TRACKERS
        # ---------------------------------------------------------------------
        self.total_connections_handled = 0
        self.flagged_ips = set()
        self.seen_threats = set()
        
        # IP specific metrics (Time-bounded)
        self.ip_connections = collections.defaultdict(int)
        self.ip_ports = collections.defaultdict(set)
        self.ip_timestamps = collections.defaultdict(list)
        self.ip_port_sequence = collections.defaultdict(list)
        self.ip_syn_count = collections.defaultdict(int)
        self.ip_udp_count = collections.defaultdict(int)

        # ---------------------------------------------------------------------
        # SUBSYSTEM INITIALIZATION
        # ---------------------------------------------------------------------
        self._load_machine_learning_model()
        self._compile_regex_signatures()

    # ========================================================================= #
    #                          INITIALIZATION HELPERS                           #
    # ========================================================================= #

    def _load_machine_learning_model(self):
        """Attempts to load the pre-trained Random Forest model for behavioral verification."""
        self.ml_model = None
        model_path = os.path.join(os.path.dirname(__file__), "ml.pkl")
        if os.path.exists(model_path):
            try:
                with open(model_path, "rb") as f:
                    self.ml_model = pickle.load(f)
                print(f"[AI ENGINE] Successfully loaded Machine Learning model ({model_path})")
            except Exception as e:
                print(f"[AI ENGINE ERR] Could not load ML model: {e}")

    def _compile_regex_signatures(self):
        """Compiles all industry-grade regular expressions used by the heuristic engine."""
        
        # 1. LOG4J_RCE: Deep obfuscations, nested lookups, alternative schemes
        self.regex_log4j = re.compile(
            rb'(?i)\$\{\s*(jndi|lower|upper|sys|env|main|spring|env|dns|rmi|ldap|ldaps|iiop|corba|ndsext|nis|nds):'
            rb'.*?\}|\$\{\s*\$\{\s*lower:j\s*\}\s*n\s*d\s*i\s*:'
        )
        
        # 2. COMMAND INJECTION: Out-of-band (OOB), pipelining, common unix/windows bins
        self.regex_cmd_inj = re.compile(
            rb'(?i)(;\s*(rm\s+-rf|wget|curl|nc\s+-e|bash\s+-i|sh\s+-i|powershell|cmd\.exe|whoami|ifconfig|ipconfig)'
            rb'|\s*\|\s*(cat|tail|head|more|less|grep|awk|sed)\s+/[a-z0-9_/-]+'
            rb'|`\s*(whoami|id|uname|pwd)\s*`'
            rb'|\$\((whoami|id|uname|pwd)\))'
        )
        
        # 3. PATH TRAVERSAL: Deep traversals, double-encoding, Windows/Linux targets
        self.regex_path_trav = re.compile(
            rb'(?i)((\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f|%252e%252e%252f|%c0%ae%c0%ae%c0%af){3,}'
            rb'|/etc/(passwd|shadow|hosts|issue|group)'
            rb'|[A-Za-z]:[\\/](Windows|WinNT|WIN32)[\\/](System32|repair|debug|boot\.ini)'
            rb'|%00|\x00)'
        )
        
        # 4. SQL INJECTION: UNION-based, Error-based, Boolean/Time-based blind
        self.regex_sqli = re.compile(
            rb'(?i)(UNION\s+(ALL\s+)?(SELECT|/\*\*/SELECT)|OR\s+1\s*=\s*1|AND\s+1\s*=\s*0'
            rb'|\'\s*OR\s*\'[a-zA-Z0-9]+\'\s*=\s*\'[a-zA-Z0-9]+'
            rb'|WAITFOR\s+DELAY\s+\'[0-9:]+\''
            rb'|pg_sleep\([0-9]+\)|SLEEP\([0-9]+\)'
            rb'|EXEC(\s|\+)+(s|x)p_execute)'
        )
        
        # 5. XSS ATTACK: Modern DOM/Reflected payloads, event handlers, pseudo-protocols
        self.regex_xss = re.compile(
            rb'(?i)(<script[^>]*>.*?</script[^>]*>'
            rb'|<[^>]+(onmous|onkey|onload|onerror|onfocus|onblur|onclick|onchange)\s*='
            rb'|javascript:(alert|confirm|prompt|eval|setTimeout|setInterval)\('
            rb'|<svg[^>]+onload'
            rb'|data:text/html;base64,)'
        )
        
        # 6. ATTACK TOOLS: Industry Grade Tool Fingerprinting database
        self.regex_attack_tools = re.compile(
            rb'(?i)(nmap|masscan|zmap|nikto|shodan|censys|zgrab|gobuster|dirb|'
            rb'sqlmap|wfuzz|ffuf|dirsearch|nuclei|whatweb|httpx|nessus|openvas|'
            rb'qualys|rapid7|acunetix|w3af|burpcollaborator|cobaltstrike|metasploit|'
            rb'meterpreter|empire|havoc|sliver)'
        )
        
        # 7. NMAP PROBES: Nmap-specific service probes and generic scanner payloads
        self.regex_nmap_probes = re.compile(
            rb'(?i)(Trinity\.txt\.bak|OPTIONS\s+/\s+RTSP/1\.0|\x01default\n|nm2@nmap\.org|'
            rb'GET\s+/nice%20ports%2C/Tri%6Eity\.txt%2ebak|'
            rb'HELP\s*\r\n|EHLO\s+foo\r\n|'
            rb'M-SEARCH\s+\*\s+HTTP/1\.1\r\nHost:\s*239\.255\.255\.250:1900)'
        )
        
        # 8. BENIGN BOTS: Comprehensive Safe-list Index
        self.regex_benign_bots = re.compile(
            rb'(?i)(googlebot|bingbot|yandexbot|baiduspider|duckduckbot|slackbot|'
            rb'twitterbot|facebookexternalhit|applebot|linkedinbot|pinterestbot|'
            rb'discordbot|telegrapbot|uptimerobot)'
        )

    # ========================================================================= #
    #                            STATE MANAGEMENT                             #
    # ========================================================================= #

    def _cleanup_old_data(self, ip, current_time, window=120):
        """Prunes historical tracking data older than the specified time window."""
        self.ip_timestamps[ip] = [t for t in self.ip_timestamps[ip] if current_time - t <= window]
        self.ip_port_sequence[ip] = [(p, t) for p, t in self.ip_port_sequence[ip] if current_time - t <= window]

    # ========================================================================= #
    #                            HEURISTIC RULES                              #
    # ========================================================================= #

    def _evaluate_network_rules(self, ip, protocol, behaviors):
        """Analyzes volumetric and network-layer behavioral anomalies."""
        
        # ---------------------------------------------------------
        # Rule 1: PORT_SCAN (Vertical or Sequential)
        # ---------------------------------------------------------
        unique_ports_recent = set()
        if self.ip_port_sequence[ip]:
            latest_time = self.ip_port_sequence[ip][-1][1]
            weighted_unique_score = 0.0
            
            for p, t in self.ip_port_sequence[ip]:
                unique_ports_recent.add(p)
                time_diff = latest_time - t
                weighted_unique_score += 1.0 * math.exp(-time_diff / 60.0) 
            
            if weighted_unique_score >= 12.0 or len(unique_ports_recent) >= 15:
                behaviors.add("PORT_SCAN")
            else:
                recent_ports = [p for p, t in self.ip_port_sequence[ip][-15:]]
                seq_count = 0
                for i in range(len(recent_ports) - 1):
                    diff = abs(recent_ports[i+1] - recent_ports[i])
                    if 0 < diff <= 4:
                        seq_count += 1
                        if seq_count >= 5:
                            behaviors.add("PORT_SCAN")
                            break
                    else:
                        seq_count = 0

        # ---------------------------------------------------------
        # Rule 2: FLOOD_ATTACK (Syn, UDP, or Burst)
        # ---------------------------------------------------------
        times = self.ip_timestamps[ip]
        if len(times) >= 15:
            if (times[-1] - times[-15]) < 1.8:
                behaviors.add("FLOOD_ATTACK")
                
            if len(times) >= 50:
                short_window = max(times[-1] - times[-10], 0.001)
                long_window = max(times[-1] - times[-50], 0.001)
                burst_ratio = (10 / short_window) / (50 / long_window)
                if burst_ratio > 3.0:
                    behaviors.add("FLOOD_ATTACK")
                    
        total_conns = max(1, self.ip_connections[ip])
        if protocol == 'TCP':
            syn_ratio = self.ip_syn_count[ip] / total_conns
            if self.ip_syn_count[ip] >= 12 and syn_ratio > 0.85:
                behaviors.add("FLOOD_ATTACK")
        elif protocol == 'UDP':
            if self.ip_udp_count[ip] >= 25:
                behaviors.add("FLOOD_ATTACK")

        # ---------------------------------------------------------
        # Rule 3: BRUTE_FORCE
        # ---------------------------------------------------------
        auth_ports = {21, 22, 23, 80, 443, 445, 3389, 5900, 3306, 1433, 5432, 27017, 6379, 11211}
        attempt_times = [t for p, t in self.ip_port_sequence[ip] if p in auth_ports]
        
        if len(attempt_times) >= 6:
            time_delta = attempt_times[-1] - attempt_times[-6] 
            if time_delta < 45.0:
                behaviors.add("BRUTE_FORCE")
            
            if len(attempt_times) >= 20:
                long_delta = attempt_times[-1] - attempt_times[-20]
                if long_delta < 600.0:
                    behaviors.add("BRUTE_FORCE")
            
            recent_auth_ports = set(p for p, t in self.ip_port_sequence[ip][-10:] if p in auth_ports)
            if len(recent_auth_ports) >= 3:
                behaviors.add("BRUTE_FORCE")

    def _evaluate_payload_rules(self, ip, protocol, payload, behaviors):
        """Analyzes Layer-7 string/byte anomalies indicative of deep exploits."""
        if not payload:
            return 0.0  # Return zero entropy if no payload presented
            
        lower_payload = payload.lower()
        entropy = 0.0
        
        # ---------------------------------------------------------
        # Rule 4: SQL_INJECTION
        # ---------------------------------------------------------
        sqli_indicators = 2 if self.regex_sqli.search(payload) else 0
        if b"select" in lower_payload and b"from" in lower_payload: sqli_indicators += 1
        if b"union" in lower_payload and b"select" in lower_payload: sqli_indicators += 2
        if lower_payload.count(b"'") >= 3 or lower_payload.count(b'"') >= 3: sqli_indicators += 1
        if b"waitfor delay" in lower_payload or b"pg_sleep" in lower_payload: sqli_indicators += 3
        
        if sqli_indicators >= 2:
            behaviors.add("SQL_INJECTION")

        # ---------------------------------------------------------
        # Rule 5: XSS_ATTACK
        # ---------------------------------------------------------
        xss_indicators = 2 if self.regex_xss.search(payload) else 0
        if b"<script" in lower_payload and b"</script>" in lower_payload: xss_indicators += 2
        if b"javascript:" in lower_payload: xss_indicators += 1
        if b"onerror" in lower_payload or b"onload" in lower_payload or b"onmouseover" in lower_payload: 
            xss_indicators += 1
        if b"data:text/html" in lower_payload and b"base64" in lower_payload:
            xss_indicators += 2
            
        if xss_indicators >= 2:
            behaviors.add("XSS_ATTACK")

        # ---------------------------------------------------------
        # Rule 6: PATH_TRAVERSAL
        # ---------------------------------------------------------
        trav_score = 2 if self.regex_path_trav.search(payload) else 0
        if payload.count(b"../") >= 3 or payload.count(b"..\\") >= 3: trav_score += 2
        if payload.count(b"%2e%2e%2f") >= 2 or payload.count(b"%2e%2e/") >= 2: trav_score += 2
        if b"/etc/passwd" in lower_payload or b"c:\\windows\\system32" in lower_payload: trav_score += 3
        
        if trav_score >= 2:
            behaviors.add("PATH_TRAVERSAL")

        # ---------------------------------------------------------
        # Rule 7: COMMAND_INJECTION
        # ---------------------------------------------------------
        cmd_score = 2 if self.regex_cmd_inj.search(payload) else 0
        if b";" in payload or b"|" in payload or b"&&" in payload or b"||" in payload:
            if any(bin in lower_payload for bin in [b"rm", b"wget", b"curl", b"nc", b"bash", b"sh"]):
                cmd_score += 2
        if (b"`" in payload and payload.count(b"`") >= 2) or b"$(" in payload:
            cmd_score += 2
            
        if cmd_score >= 2:
            behaviors.add("COMMAND_INJECTION")

        # ---------------------------------------------------------
        # Rule 8: LOG4J_RCE
        # ---------------------------------------------------------
        log4j_score = 3 if self.regex_log4j.search(payload) else 0
        if b"${" in payload and b"}" in payload:
            if any(proto in lower_payload for proto in [b"jndi:", b"ldap:", b"rmi:", b"dns:", b"iiop:"]):
                log4j_score += 3
            if b"lower:" in lower_payload or b"upper:" in lower_payload or b"sys:" in lower_payload:
                log4j_score += 2
                
        if log4j_score >= 3:
            behaviors.add("LOG4J_RCE")

        # ---------------------------------------------------------
        # Rule 9: ATTACK_TOOL_FINGERPRINT
        # ---------------------------------------------------------
        tool_score = 0
        if self.regex_attack_tools.search(payload): tool_score += 3
        if self.regex_nmap_probes.search(payload): tool_score += 3
        
        if payload in (b"\r\n\r\n", b"\r\n", b"") and protocol == 'TCP':
            empty_sends = sum(1 for p, t in self.ip_port_sequence[ip] if len(payload) <= 4)
            if empty_sends >= 5:
                tool_score += 2
                
        if tool_score >= 2:
            behaviors.add("ATTACK_TOOL_FINGERPRINT")

        # ---------------------------------------------------------
        # Rule 10: BENIGN_BOT_CRAWLER
        # ---------------------------------------------------------
        if self.regex_benign_bots.search(payload):
            if b"HTTP/1." in payload and b"User-Agent:" in payload:
                behaviors.add("BENIGN_BOT_CRAWLER")
            elif b"googlebot" in lower_payload or b"bingbot" in lower_payload:
                behaviors.add("BENIGN_BOT_CRAWLER")

        # ---------------------------------------------------------
        # Rule 11: BANNER_GRAB
        # ---------------------------------------------------------
        if 0 < len(payload) <= 24:
            is_recon = b"GET" in payload or b"OPTIONS" in payload or b"HEAD" in payload or payload.isalpha()
            not_known_tool = "ATTACK_TOOL_FINGERPRINT" not in behaviors and "BENIGN_BOT_CRAWLER" not in behaviors
            
            if is_recon and not_known_tool:
                if payload.endswith(b"\r\n\r\n") or payload.endswith(b"\n") or payload.isalpha():
                    behaviors.add("BANNER_GRAB")
                    
            if protocol == 'TCP' and (b"SSH-" in payload or b"TELNET" in payload):
                behaviors.add("BANNER_GRAB")

        # ---------------------------------------------------------
        # Rule 12: PAYLOAD_ANOMALY
        # ---------------------------------------------------------
        if len(payload) >= 32:
            counts = collections.Counter(payload)
            entropy = -sum((count/len(payload)) * math.log2(count/len(payload)) for count in counts.values())
            
            if entropy > 7.6:
                behaviors.add("PAYLOAD_ANOMALY")
                
            non_printable = sum(1 for b in payload if b < 32 or b > 126)
            npcr = non_printable / len(payload)
            
            if npcr > 0.4 and entropy > 6.0:
                 behaviors.add("PAYLOAD_ANOMALY")
                 
        return entropy

    # ========================================================================= #
    #                            CORE ENTRY POINT                             #
    # ========================================================================= #

    def analyze(self, ip, port, payload=None, protocol='TCP', flags=0):
        """
        Main pipeline evaluating multi-vector network activities and payloads.

        Pipeline order:
          1. Update IP state trackers
          2. Run rule engine (payload rules + network rules) → produces behaviors set
          3. Run ML model on the same behavior-derived features it was trained on
             (dest_port, behavior_count, has_brute, has_scan, has_exploit)
          4. ML acts as second-opinion validator — can upgrade threat level for
             patterns the rules missed, labelled as ML_ANOMALY

        Returns: (behaviors_list, threat_level, profile_name)
        """
        self.total_connections_handled += 1
        current_time = time.time()

        # Update core structural trackers
        self.ip_connections[ip] += 1
        self.ip_ports[ip].add(port)
        self.ip_timestamps[ip].append(current_time)
        self.ip_port_sequence[ip].append((port, current_time))

        if protocol == 'UDP':
            self.ip_udp_count[ip] += 1
        elif protocol == 'TCP' and payload is None:
            self.ip_syn_count[ip] += 1

        # Purge stale memory to ensure moving averages represent immediate reality
        self._cleanup_old_data(ip, current_time, window=120)

        # ---------------------------------------------------
        # 1. Deep Heuristic Rule Engine (runs unconditionally)
        # ---------------------------------------------------
        behaviors = set()
        self._evaluate_payload_rules(ip, protocol, payload, behaviors)
        self._evaluate_network_rules(ip, protocol, behaviors)

        behaviors_list = list(behaviors)
        rule_threat = "LOW"

        critical = {"LOG4J_RCE", "SQL_INJECTION", "XSS_ATTACK", "PATH_TRAVERSAL", "COMMAND_INJECTION"}
        high     = {"PORT_SCAN", "FLOOD_ATTACK", "BRUTE_FORCE", "ATTACK_TOOL_FINGERPRINT"}

        if behaviors.intersection(critical):
            rule_threat = "CRITICAL"
        elif behaviors.intersection(high):
            rule_threat = "HIGH"
        elif behaviors_list:
            rule_threat = "MEDIUM"

        # ---------------------------------------------------
        # 2. ML Model — Second-Opinion Validator
        #    Uses the SAME 5 features it was trained on in ml.py:
        #      [dest_port, behavior_count, has_brute, has_scan, has_exploit]
        #    This ensures training and inference are identical.
        # ---------------------------------------------------
        if self.ml_model is not None:
            try:
                EXPLOIT_TAGS = {
                    "LOG4J_RCE", "COMMAND_INJECTION", "SQL_INJECTION",
                    "XSS_ATTACK", "PATH_TRAVERSAL", "PAYLOAD_ANOMALY"
                }
                behavior_count = len(behaviors_list)
                has_brute   = 1 if any("BRUTE" in b for b in behaviors_list) else 0
                has_scan    = 1 if any("SCAN"  in b for b in behaviors_list) else 0
                has_exploit = 1 if any(b in EXPLOIT_TAGS for b in behaviors_list) else 0

                features = np.array([[port, behavior_count, has_brute, has_scan, has_exploit]])
                LABEL_NAMES = {0: "LOW", 1: "MEDIUM", 2: "HIGH", 3: "CRITICAL"}
                ml_pred = self.ml_model.predict(features)[0]
                ml_threat = LABEL_NAMES.get(ml_pred, "LOW") if isinstance(ml_pred, int) else ml_pred

                # Upgrade threat level if ML detects something the rules missed
                THREAT_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
                if THREAT_RANK.get(ml_threat, 0) > THREAT_RANK.get(rule_threat, 0):
                    rule_threat = ml_threat
                    behaviors_list.append("ML_ANOMALY")
            except Exception:
                pass

        # ---------------------------------------------------
        # 3. Final Threat Action Allocation
        # ---------------------------------------------------
        if behaviors_list or rule_threat != "LOW":
            self.flagged_ips.add(ip)
            self.seen_threats.update(behaviors_list)

        profile_name = "LOW"
        if rule_threat in ("HIGH", "CRITICAL"):
            profile_name = "HIGH"
        elif rule_threat == "MEDIUM":
            profile_name = "MEDIUM"

        return behaviors_list if behaviors_list else ["NONE"], rule_threat, profile_name
