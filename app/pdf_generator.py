# ── Standard Library ────────────────────────────────────────────────────────
import os
import re
import sys
import time
import warnings
from collections import Counter

warnings.filterwarnings("ignore", category=DeprecationWarning)

# ── Path Setup (must come before local imports) ──────────────────────────────
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

# ── Local Project Imports ─────────────────────────────────────────────────────
from infra.settings import LOG_FILE

# ── Third-Party: PDF Generation ───────────────────────────────────────────────
try:
    from fpdf import FPDF
except ImportError:
    print("[-] Error: 'fpdf' library is missing.")
    print("[*] Run: python -m pip install fpdf2")
    sys.exit(1)

PDF_FILENAME = os.path.join(BASE_DIR, "app", f"Threat_Report_{int(time.time())}.pdf")

def parse_logs():
    """Parses the honeypot log file and aggregates statistics."""
    if not os.path.exists(LOG_FILE):
        print(f"[-] Error: {LOG_FILE} not found. Has the honeypot logged anything yet?")
        return None
        
    print(f"[*] Parsing {LOG_FILE}...")
    
    total_connections = 0
    ip_counter = Counter()
    port_counter = Counter()
    threat_counter = Counter()
    behaviors_list = Counter()
    
    # Regex to match the log format
    log_pattern = re.compile(
        r"IP:\s*(?P<ip>[\d\.]+)\s*\|.*?"
        r"Port:\s*(?P<port>\d+)\s*\|.*?"
        r"Threat:\s*(?P<threat>\w+)\s*\|.*?"
        r"Behaviors:\s*(?P<behaviors>.*)"
    )
    
    with open(LOG_FILE, "r") as f:
        for line in f:
            match = log_pattern.search(line)
            if match:
                total_connections += 1
                ip = match.group("ip")
                port = match.group("port")
                threat = match.group("threat")
                behaviors = match.group("behaviors").strip()
                
                ip_counter[ip] += 1
                port_counter[port] += 1
                threat_counter[threat] += 1
                
                if behaviors and behaviors.lower() != "none":
                    for b in behaviors.split(","):
                        behaviors_list[b.strip()] += 1
    
    if total_connections == 0:
        return None

    # Compile a secure summary
    summary = {
        "total_connections": total_connections,
        "unique_ips": len(ip_counter),
        "top_5_ips": ip_counter.most_common(5),
        "top_5_ports": port_counter.most_common(5),
        "threat_levels": dict(threat_counter),
        "top_behaviors": behaviors_list.most_common(5)
    }
    return summary

def prompt_text(summary_data):
    """Builds the Gemini prompt string."""
    return f"""
    Write a THREAT INTELLIGENCE REPORT based on the following honeypot data.

    STRICT FORMAT (use exactly these headings, in this order):

    THREAT INTELLIGENCE REPORT
    DATE: {time.strftime('%B %d, %Y')}

    EXECUTIVE SUMMARY
    (High-level summary of {summary_data['total_connections']} connections. State scale, attacker diversity,
    and whether activity is automated scanning, distributed, or targeted. Lead with the most critical finding.)

    ATTACKER PROFILE AND STATISTICS
    Total Connections: {summary_data['total_connections']}
    Unique IPs: {summary_data['unique_ips']}
    Top IPs: {summary_data['top_5_ips']}
    (Classify each IP as Internal/Private or External. Infer attacker sophistication where data supports it.)

    TARGETED SERVICES
    Top Ports: {summary_data['top_5_ports']}
    (Map each port to its service. Explain why it is targeted. Flag high-risk ports.)

    THREAT LEVEL AND BEHAVIORAL ANALYSIS
    Threat Distribution: {summary_data['threat_levels']}
    Behaviors: {summary_data['top_behaviors']}
    (Interpret risk posture. Analyse scanning patterns, automation indicators, attacker intent.)

    CONCLUSION AND RECOMMENDATIONS
    (Prioritised, actionable recommendations tied directly to the observed data.
    Separate CRITICAL immediate actions from general improvements.)

    CRITICAL INSTRUCTIONS:
    - DO NOT use markdown (no **, ##, backticks).
    - DO NOT include TO, FROM, or SUBJECT headers.
    - Be factual and direct. State exactly what is critical and what is okay.
    - No hallucinated data. No filler. Every sentence must add value.
    - Output must be clean plain text suitable for PDF rendering.
    """


def _fallback_report(summary_data):
    """Generates a structured plain-text report when the AI API is unavailable."""
    current_date = time.strftime('%B %d, %Y')
    text = (
        f"THREAT INTELLIGENCE REPORT\n"
        f"DATE: {current_date}\n\n"
        "EXECUTIVE SUMMARY\n"
        f"This report summarises {summary_data['total_connections']:,} connection attempts recorded by the "
        f"honeypot from {summary_data['unique_ips']} unique IP address(es). "
        "AI narrative generation was unavailable; all data below is derived directly from raw logs.\n\n"
        "ATTACKER PROFILE AND STATISTICS\n"
        f"- Total Connections : {summary_data['total_connections']:,}\n"
        f"- Unique Attacker IPs: {summary_data['unique_ips']}\n"
        "Top IPs Identified:\n"
    )
    for ip, count in summary_data['top_5_ips']:
        text += f"  - {ip}: {count:,} connections\n"

    text += "\nTARGETED SERVICES\n"
    for port, count in summary_data['top_5_ports']:
        text += f"  - Port {port}: {count:,} attempts\n"

    text += "\nTHREAT LEVEL AND BEHAVIORAL ANALYSIS\n"
    for level, count in summary_data['threat_levels'].items():
        text += f"  - {level}: {count:,}\n"
    text += "\nIdentified Behaviors:\n"
    for behavior, count in summary_data['top_behaviors']:
        text += f"  - {behavior}: {count:,} instances\n"

    text += (
        "\nCONCLUSION AND RECOMMENDATIONS\n"
        "- Identify the device(s) responsible for the highest connection volumes.\n"
        "- Verify whether scanning is from an authorised internal security tool.\n"
        "- If unauthorised, isolate the host and investigate for compromise.\n"
        "- Restrict internal-to-internal port scanning via firewall policy.\n"
        "- Review IDS/IPS rules and update signatures based on observed behaviors."
    )
    return text


def generate_report(summary_data):
    """Build the local static report used by the PDF generator."""
    return _fallback_report(summary_data)

# ─── Colour Palette ─────────────────────────────────────────────────────────────
COL_NAVY       = (10,  25,  60)   # Dark navy background / banners
COL_ACCENT     = (220, 50,  50)   # Red accent (critical)
COL_AMBER      = (230, 140, 0)    # Amber (high)
COL_YELLOW     = (240, 200, 0)    # Yellow (medium)
COL_GREEN      = (30,  160, 80)   # Green (low / ok)
COL_LIGHT_BG   = (240, 242, 248)  # Light section background
COL_WHITE      = (255, 255, 255)
COL_DARK_TEXT  = (20,  20,  40)
COL_MID_GREY   = (120, 125, 140)

THREAT_COLOURS = {
    "CRITICAL": COL_ACCENT,
    "HIGH":     COL_AMBER,
    "MEDIUM":   COL_YELLOW,
    "LOW":      COL_GREEN,
}

PORT_SERVICES = {
    "22": "SSH", "80": "HTTP", "443": "HTTPS", "21": "FTP",
    "23": "Telnet", "25": "SMTP", "53": "DNS", "3306": "MySQL",
    "3389": "RDP", "8080": "HTTP-Alt", "8443": "HTTPS-Alt",
    "110": "POP3", "143": "IMAP", "445": "SMB", "139": "NetBIOS",
    "5900": "VNC", "5800": "VNC-Web", "3128": "Squid Proxy",
    "111": "RPCbind", "7777": "Oracle/Misc", "8008": "HTTP-Alt",
    "2222": "SSH-Alt", "8888": "Dev Server", "9200": "Elasticsearch",
    "27017": "MongoDB", "6379": "Redis", "5432": "PostgreSQL",
    "1433": "MSSQL", "1521": "Oracle DB", "5000": "Flask/Dev",
}

class VisualPDFReport(FPDF):
    """Premium visual honeypot PDF report with colour sections and charts."""

    # ── Cover Banner ──────────────────────────────────────────────────────────
    def cover_banner(self, date_str):
        # Dark navy full-width background
        self.set_fill_color(*COL_NAVY)
        self.rect(0, 0, 210, 55, 'F')
        # Red accent stripe at bottom of banner
        self.set_fill_color(*COL_ACCENT)
        self.rect(0, 52, 210, 3, 'F')
        # Title text
        self.set_xy(0, 10)
        self.set_text_color(*COL_WHITE)
        self.set_font("Arial", "B", 22)
        self.cell(210, 10, "THREAT INTELLIGENCE REPORT", align="C", ln=True)
        self.set_font("Arial", "", 10)
        self.set_text_color(180, 190, 210)
        self.cell(210, 8, f"AI-Enhanced Adaptive Honeypot  |  Generated: {date_str}", align="C", ln=True)
        self.set_text_color(*COL_DARK_TEXT)
        self.ln(12)

    # ── Section Heading ───────────────────────────────────────────────────────
    def section_heading(self, title):
        self.set_fill_color(*COL_NAVY)
        self.set_text_color(*COL_WHITE)
        self.set_font("Arial", "B", 11)
        self.cell(0, 8, f"   {title}", fill=True, ln=True)
        self.set_text_color(*COL_DARK_TEXT)
        self.ln(2)

    # ── Body Text ─────────────────────────────────────────────────────────────
    def body_text(self, text):
        self.set_font("Arial", "", 9.5)
        self.set_text_color(*COL_DARK_TEXT)
        # Sanitise unicode
        text = (text.replace("\u2019", "'")
                    .replace("\u201c", '"').replace("\u201d", '"')
                    .replace("\u2014", "-").replace("\u2013", "-")
                    .replace("\u2022", "-").replace("\u25cf", "-")
                    .replace("*", ""))
        text = text.encode('latin-1', 'replace').decode('latin-1')
        self.multi_cell(0, 5.5, text)
        self.ln(2)

    # ── Stat Cards Row ────────────────────────────────────────────────────────
    def stat_cards(self, cards):
        """cards = list of (label, value, colour_rgb)"""
        card_w = 190 / len(cards)
        x_start = self.get_x()
        y_start = self.get_y()
        for label, value, colour in cards:
            self.set_fill_color(*colour)
            self.rect(x_start, y_start, card_w - 2, 20, 'F')
            # Value
            self.set_xy(x_start, y_start + 2)
            self.set_font("Arial", "B", 14)
            self.set_text_color(*COL_WHITE)
            self.cell(card_w - 2, 8, str(value), align="C")
            # Label
            self.set_xy(x_start, y_start + 11)
            self.set_font("Arial", "", 7)
            self.cell(card_w - 2, 6, label, align="C")
            x_start += card_w
        self.set_text_color(*COL_DARK_TEXT)
        self.set_xy(self.l_margin, y_start + 24)

    # ── Threat Level Bar Chart ────────────────────────────────────────────────
    def threat_bar_chart(self, threat_levels):
        total = sum(threat_levels.values()) or 1
        bar_max_w = 120
        label_col_w = 22
        count_col_w = 28
        y = self.get_y()
        self.set_font("Arial", "B", 8)
        self.set_text_color(*COL_MID_GREY)
        self.cell(label_col_w, 5, "Level", ln=False)
        self.cell(bar_max_w, 5, "Distribution", ln=False)
        self.cell(count_col_w, 5, "Count", ln=True)
        self.set_text_color(*COL_DARK_TEXT)

        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        for level in order:
            count = threat_levels.get(level, 0)
            if count == 0:
                continue
            bar_w = max(1, int((count / total) * bar_max_w))
            colour = THREAT_COLOURS.get(level, COL_MID_GREY)
            y = self.get_y()
            # Label
            self.set_font("Arial", "B", 8)
            self.cell(label_col_w, 7, level, ln=False)
            # Bar
            self.set_fill_color(*colour)
            self.rect(self.get_x(), y + 1.5, bar_w, 4.5, 'F')
            self.set_x(self.get_x() + bar_max_w)
            # Count
            self.set_font("Arial", "", 8)
            self.cell(count_col_w, 7, f"{count:,}", align="R", ln=True)
        self.ln(3)

    # ── Behaviour Table ──────────────────────────────────────────────────────
    def behaviour_table(self, behaviors):
        col_w_name = 120
        col_w_count = 30
        col_w_bar   = 40
        total = behaviors[0][1] if behaviors else 1

        # Header row
        self.set_fill_color(*COL_NAVY)
        self.set_text_color(*COL_WHITE)
        self.set_font("Arial", "B", 8)
        self.cell(col_w_name,  7, "   Behavior",  fill=True, border=0)
        self.cell(col_w_count, 7, "Instances",    fill=True, border=0, align="R")
        self.cell(col_w_bar,   7, "Frequency",    fill=True, border=0, ln=True)
        self.set_text_color(*COL_DARK_TEXT)

        alternating = False
        for behavior, count in behaviors:
            bg = COL_LIGHT_BG if alternating else COL_WHITE
            self.set_fill_color(*bg)
            self.set_font("Arial", "", 8)
            ratio = count / total
            bar_w = max(1, int(ratio * (col_w_bar - 4)))
            y = self.get_y()
            x_after_name = self.l_margin + col_w_name + col_w_count

            self.cell(col_w_name,  6, f"   {behavior}",  fill=True, border=0)
            self.cell(col_w_count, 6, f"{count:,}",      fill=True, border=0, align="R")
            # Mini bar inside the cell
            self.set_fill_color(*COL_ACCENT)
            self.rect(x_after_name + 1, y + 1.2, bar_w, 3.6, 'F')
            self.set_fill_color(*bg)
            self.rect(x_after_name + 1 + bar_w, y + 1.2, col_w_bar - bar_w - 2, 3.6, 'F')
            self.ln(6)
            alternating = not alternating
        self.ln(3)

    # ── Top IPs Table ────────────────────────────────────────────────────────
    def ip_table(self, top_ips):
        PRIVATE = ("10.", "192.168.", "172.", "127.")
        self.set_fill_color(*COL_NAVY)
        self.set_text_color(*COL_WHITE)
        self.set_font("Arial", "B", 8)
        self.cell(60, 7, "   IP Address",  fill=True)
        self.cell(35, 7, "Connections",    fill=True, align="R")
        self.cell(35, 7, "Share",          fill=True, align="R")
        self.cell(60, 7, "Classification", fill=True, ln=True)
        self.set_text_color(*COL_DARK_TEXT)

        total = sum(c for _, c in top_ips) or 1
        alternating = False
        for ip, count in top_ips:
            is_private = any(ip.startswith(p) for p in PRIVATE)
            classification = "Internal (Private)" if is_private else "External (Public)"
            cls_colour = COL_AMBER if is_private else COL_ACCENT
            bg = COL_LIGHT_BG if alternating else COL_WHITE
            self.set_fill_color(*bg)
            self.set_font("Arial", "", 8)
            share = f"{count/total*100:.1f}%"
            self.cell(60, 6, f"   {ip}",        fill=True)
            self.cell(35, 6, f"{count:,}",      fill=True, align="R")
            self.cell(35, 6, share,             fill=True, align="R")
            # Classification badge colour
            self.set_text_color(*cls_colour)
            self.cell(60, 6, f"  {classification}", fill=True)
            self.set_text_color(*COL_DARK_TEXT)
            self.ln()
            alternating = not alternating
        self.ln(3)

    # ── Top Ports Table ──────────────────────────────────────────────────────
    def ports_table(self, top_ports):
        self.set_fill_color(*COL_NAVY)
        self.set_text_color(*COL_WHITE)
        self.set_font("Arial", "B", 8)
        self.cell(30, 7, "   Port",    fill=True)
        self.cell(60, 7, "Service",    fill=True)
        self.cell(35, 7, "Attempts",   fill=True, align="R")
        self.cell(65, 7, "Risk Notes", fill=True, ln=True)
        self.set_text_color(*COL_DARK_TEXT)

        alternating = False
        for port_str, count in top_ports:
            service = PORT_SERVICES.get(port_str, "Unknown")
            bg = COL_LIGHT_BG if alternating else COL_WHITE
            self.set_fill_color(*bg)
            self.set_font("Arial", "", 8)
            # Colour flagging for sensitive ports
            sensitive = port_str in ("22","23","3389","5900","445","3306","27017","6379","9200","1521","1433")
            self.cell(30, 6, f"   {port_str}", fill=True)
            self.cell(60, 6, service,          fill=True)
            self.cell(35, 6, f"{count:,}",     fill=True, align="R")
            note_colour = COL_ACCENT if sensitive else COL_GREEN
            self.set_text_color(*note_colour)
            note = "High-Risk" if sensitive else "Standard"
            self.cell(65, 6, f"  {note}", fill=True)
            self.set_text_color(*COL_DARK_TEXT)
            self.ln()
            alternating = not alternating
        self.ln(3)

    # ── Footer ───────────────────────────────────────────────────────────────
    def footer(self):
        self.set_y(-12)
        self.set_fill_color(*COL_NAVY)
        self.rect(0, self.get_y(), 210, 12, 'F')
        self.set_font("Arial", "I", 7)
        self.set_text_color(*COL_WHITE)
        self.cell(0, 12, f"AI-Enhanced Honeypot  |  Confidential  |  Page {self.page_no()}", align="C")
        self.set_text_color(*COL_DARK_TEXT)


def _extract_section(text, heading):
    """Extract the narrative text that comes after a section heading."""
    # Try to find the block of text after 'heading' and before the next ALL-CAPS heading
    pattern = re.compile(
        rf"{re.escape(heading)}\s*\n(.*?)(?=\n[A-Z][A-Z ]+\n|\Z)",
        re.DOTALL | re.IGNORECASE
    )
    m = pattern.search(text)
    if m:
        return m.group(1).strip()
    return ""


def export_to_pdf(report_text, filename, summary_data):
    """Render a visually rich, colour-coded PDF from the AI narrative + raw data."""
    print(f"[*] Generating visual PDF: {filename}...")
    date_str = time.strftime('%B %d, %Y  %H:%M')

    pdf = VisualPDFReport()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.set_margins(10, 10, 10)
    pdf.add_page()

    # ── Cover Banner ─────────────────────────────────────────────────────────
    pdf.cover_banner(date_str)

    # ── KPI Stat Cards ───────────────────────────────────────────────────────
    total_c   = summary_data['total_connections']
    unique_ip = summary_data['unique_ips']
    critical  = summary_data['threat_levels'].get('CRITICAL', 0)
    high      = summary_data['threat_levels'].get('HIGH', 0)
    pdf.stat_cards([
        ("Total Connections", f"{total_c:,}",   COL_NAVY),
        ("Unique Attackers",  f"{unique_ip:,}", COL_ACCENT),
        ("Critical Events",   f"{critical:,}",  COL_AMBER),
        ("High Events",       f"{high:,}",      COL_GREEN),
    ])

    # ── EXECUTIVE SUMMARY ────────────────────────────────────────────────────
    pdf.section_heading("EXECUTIVE SUMMARY")
    exec_text = _extract_section(report_text, "EXECUTIVE SUMMARY")
    if not exec_text:
        exec_text = (
            f"The honeypot recorded {total_c:,} connection attempts from {unique_ip} unique IP address(es). "
            f"A total of {critical:,} events were classified as CRITICAL, indicating highly automated scanning activity."
        )
    pdf.body_text(exec_text)

    # ── ATTACKER PROFILE ─────────────────────────────────────────────────────
    pdf.section_heading("ATTACKER PROFILE AND STATISTICS")
    attacker_text = _extract_section(report_text, "ATTACKER PROFILE AND STATISTICS")
    if attacker_text:
        pdf.body_text(attacker_text)
    pdf.ip_table(summary_data['top_5_ips'])

    # ── TARGETED SERVICES ────────────────────────────────────────────────────
    pdf.section_heading("TARGETED SERVICES")
    services_text = _extract_section(report_text, "TARGETED SERVICES")
    if services_text:
        pdf.body_text(services_text)
    pdf.ports_table(summary_data['top_5_ports'])

    # ── THREAT LEVEL AND BEHAVIORAL ANALYSIS ─────────────────────────────────
    pdf.section_heading("THREAT LEVEL AND BEHAVIORAL ANALYSIS")
    behavior_text = _extract_section(report_text, "THREAT LEVEL AND BEHAVIORAL ANALYSIS")
    if behavior_text:
        pdf.body_text(behavior_text)

    pdf.set_font("Arial", "B", 9)
    pdf.cell(0, 6, "Threat Level Distribution:", ln=True)
    pdf.ln(1)
    pdf.threat_bar_chart(summary_data['threat_levels'])

    pdf.set_font("Arial", "B", 9)
    pdf.cell(0, 6, "Attack Behavior Frequency:", ln=True)
    pdf.ln(1)
    pdf.behaviour_table(summary_data['top_behaviors'])

    # ── CONCLUSION AND RECOMMENDATIONS ────────────────────────────────────────
    pdf.section_heading("CONCLUSION AND RECOMMENDATIONS")
    conc_text = _extract_section(report_text, "CONCLUSION AND RECOMMENDATIONS")
    if not conc_text:
        conc_text = (
            "- Identify any internal IPs generating high-volume connection attempts.\n"
            "- Verify that all detected scanning is from authorised security tools.\n"
            "- Restrict internal-to-internal port scanning via firewall policy.\n"
            "- Review and harden services on frequently targeted ports.\n"
            "- Update IDS/IPS signatures based on observed behavior patterns."
        )
    pdf.body_text(conc_text)

    # ── Output ───────────────────────────────────────────────────────────────
    try:
        pdf.output(filename)
        print(f"[+] Visual report saved: {filename}")
    except Exception as e:
        print(f"[-] Failed to write PDF: {e}")


if __name__ == "__main__":
    try:
        data = parse_logs()

        if data:
            print(f"[+] Found {data['total_connections']} connections.")
            report_text = generate_report(data)
            if report_text:
                export_to_pdf(report_text, PDF_FILENAME, data)
        else:
            print("[-] Not enough data in log file.")
    except KeyboardInterrupt:
        pass  # Silently exit on Ctrl+C

