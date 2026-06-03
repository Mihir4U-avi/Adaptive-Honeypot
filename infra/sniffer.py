"""
sniffer.py — Ultra-Visibility Honeypot Sniffer (No Admin Required)
==================================================================

Strategy: Full visibility WITHOUT raw sockets by combining:

1. SELECTOR-BASED TCP SNIFFER
   - Binds a non-blocking TCP socket on every free port (1-65535)
   - Uses selectors.DefaultSelector so all 60k+ ports share ONE thread
   - Catches full-connection probes: Googlebot, Shodan, Censys, Masscan
     (they all complete the full TCP handshake)
   
2. UDP PORT LISTENERS
   - Binds a UDP socket on every free port
   - Catches UDP-based service discovery (DNS, NTP, SNMP probes)
   - Does NOT require admin/raw sockets

3. SMART BARE-CONNECT LOGGING
   - Even if a scanner connects but sends ZERO bytes, it's still logged
   - Previously these were silently dropped

4. GOOGLEBOT / COMMERCIAL SCANNER FINGERPRINTING
   - Payload analysis tailored for Googlebot, Shodan, Censys, ZGrab
   - User-Agent based identification

WHY NO ADMIN NEEDED:
   Raw sockets are only necessary for SYN scans (nmap -sS) where the
   attacker intentionally NEVER completes the TCP handshake. Googlebot,
   Shodan, Censys, ZGrab and all mass-internet scanners DO complete the
   handshake because they actually WANT to read the service banner.
   A standard TCP socket (no admin) is 100% sufficient for these.
"""
import selectors
import socket
import threading
import os
import sys
import time
import struct
from typing import Set

# ── Path Setup ────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from infra.logger import log_connection
from infra.rate_limiter import RateLimiter


class UniversalRawSniffer:
    """
    Full-visibility sniffer using standard (non-root) TCP + UDP sockets.
    
    Automatically tries raw socket mode first (admin). If that fails,
    falls back to the ultra-comprehensive selector + UDP mode that catches
    Googlebot, Shodan, Censys, and every other real-world internet scanner
    without requiring any elevated privileges.
    """

    def __init__(self, ai_engine, excluded_ports: Set[int] = None):
        self.ai_engine = ai_engine
        self.excluded_ports = excluded_ports or set()
        self.running = False
        self.rate_limiter = RateLimiter()
        self._raw_socket = None
        self._sel = selectors.DefaultSelector()
        self._udp_sockets = []
        self._bound_tcp = 0
        self._bound_udp = 0

    # ──────────────────────────────────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────────────────────────────────

    def start(self):
        self.running = True

        # Try raw socket first (only works with Admin on Windows)
        if self._try_start_raw():
            print("[*] Sniffer: UNIVERSAL RAW MODE — sees SYN scans + UDP + ICMP + all traffic")
        else:
            print("[*] Sniffer: HIGH-VISIBILITY MODE — catches Googlebot, Shodan, Censys, Masscan (no admin needed)")
            self._start_selector_tcp()
            self._start_udp_listeners()
            print(f"[*] Sniffer: Bound {self._bound_tcp:,} TCP ghost ports + {self._bound_udp:,} UDP ports")
            
            # Start selector event loop
            tcp_thread = threading.Thread(target=self._selector_tcp_loop, daemon=True)
            tcp_thread.start()

    def stop(self):
        self.running = False
        if self._raw_socket:
            try:
                self._raw_socket.close()
            except Exception:
                pass
        try:
            self._sel.close()
        except Exception:
            pass
        for s in self._udp_sockets:
            try:
                s.close()
            except Exception:
                pass

    # ──────────────────────────────────────────────────────────────────────────
    # Raw Socket Mode (Admin/Root only)
    # ──────────────────────────────────────────────────────────────────────────

    def _try_start_raw(self) -> bool:
        """Attempt raw socket mode. Returns True on success, False on failure."""
        try:
            if os.name == 'nt':
                raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                raw.bind(("0.0.0.0", 0))
                raw.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            else:
                raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            self._raw_socket = raw
            thread = threading.Thread(target=self._raw_loop, daemon=True)
            thread.start()
            return True
        except (OSError, PermissionError):
            return False

    def _raw_loop(self):
        while self.running:
            try:
                data, addr = self._raw_socket.recvfrom(65565)
                # Parse IP header
                iph   = struct.unpack('!BBHHHBBH4s4s', data[0:20])
                ihl   = (iph[0] & 0xF) * 4
                proto = iph[6]
                src   = socket.inet_ntoa(iph[8])

                if proto == 6:    # TCP
                    self._handle_raw_tcp(data, ihl, src)
                elif proto == 17:  # UDP
                    self._handle_raw_udp(data, ihl, src)
                elif proto == 1:   # ICMP
                    self._handle_raw_icmp(src)
            except Exception:
                continue

    def _handle_raw_tcp(self, buf, ihl, src_ip):
        if len(buf) < ihl + 20:
            return
        tcph = struct.unpack('!HHLLBBHHH', buf[ihl:ihl+20])
        dst_port  = tcph[1]
        flags     = tcph[5]
        tcph_len  = (tcph[4] >> 4) * 4
        payload   = buf[ihl + tcph_len:]

        if dst_port in self.excluded_ports:
            return
        if not self.rate_limiter.allow(src_ip):
            return

        is_syn = bool(flags & 0x02) and not bool(flags & 0x10)
        behaviors, threat, profile = self.ai_engine.analyze(
            src_ip, dst_port, payload or None, protocol='TCP', flags=flags
        )
        if "GHOST_HIT" not in behaviors:
            behaviors.append("GHOST_HIT")
        if is_syn and "STEALTH_SYN_SCAN" not in behaviors:
            behaviors.append("STEALTH_SYN_SCAN")
        log_connection(src_ip, dst_port, "GHOST", threat, profile, behaviors)

    def _handle_raw_udp(self, buf, ihl, src_ip):
        if len(buf) < ihl + 8:
            return
        udph     = struct.unpack('!HHHH', buf[ihl:ihl+8])
        dst_port = udph[1]
        payload  = buf[ihl+8:]

        if dst_port in self.excluded_ports:
            return
        if not self.rate_limiter.allow(src_ip):
            return

        behaviors, threat, profile = self.ai_engine.analyze(
            src_ip, dst_port, payload or None, protocol='UDP'
        )
        for tag in ("GHOST_HIT", "UDP_PROBE"):
            if tag not in behaviors:
                behaviors.append(tag)
        log_connection(src_ip, dst_port, "GHOST", threat, profile, behaviors)

    def _handle_raw_icmp(self, src_ip):
        if not self.rate_limiter.allow(src_ip):
            return
        behaviors, threat, profile = self.ai_engine.analyze(src_ip, 0, b"", protocol='ICMP')
        for tag in ("GHOST_HIT", "ICMP_PING"):
            if tag not in behaviors:
                behaviors.append(tag)
        log_connection(src_ip, 0, "GHOST", threat, profile, behaviors)

    # ──────────────────────────────────────────────────────────────────────────
    # HIGH-VISIBILITY MODE: Selector TCP + UDP binding (No Admin Required)
    # ──────────────────────────────────────────────────────────────────────────

    def _start_selector_tcp(self):
        """
        Bind a non-blocking TCP socket on every free port.
        This is the NO-ADMIN path. It catches ALL real-world internet scanners
        that complete the TCP handshake (Googlebot, Shodan, Censys, Masscan, ZGrab).
        """
        for port in range(1, 65536):
            if port in self.excluded_ports:
                continue
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.setblocking(False)
                s.bind(("0.0.0.0", port))
                s.listen(5)
                self._sel.register(s, selectors.EVENT_READ, data=('tcp', port))
                self._bound_tcp += 1
            except OSError:
                pass

    def _start_udp_listeners(self):
        """
        Bind a UDP socket on every port not already occupied.
        Each socket spawns a tiny receiver thread.
        No admin required for UDP sockets.
        """
        for port in range(1, 65536):
            if port in self.excluded_ports:
                continue
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.settimeout(0)  # non-blocking
                s.bind(("0.0.0.0", port))
                # Register UDP with selector too
                self._sel.register(s, selectors.EVENT_READ, data=('udp', port))
                self._udp_sockets.append(s)
                self._bound_udp += 1
            except OSError:
                pass

    def _selector_tcp_loop(self):
        """
        Single I/O multiplexed loop handling BOTH TCP and UDP ghost ports.
        """
        while self.running:
            try:
                events = self._sel.select(timeout=1.0)
                for key, mask in events:
                    proto, port = key.data
                    sock = key.fileobj
                    if proto == 'tcp':
                        threading.Thread(
                            target=self._accept_tcp,
                            args=(sock, port),
                            daemon=True
                        ).start()
                    elif proto == 'udp':
                        threading.Thread(
                            target=self._read_udp,
                            args=(sock, port),
                            daemon=True
                        ).start()
            except Exception:
                if not self.running:
                    break
                time.sleep(0.05)

    def _accept_tcp(self, server_sock, port):
        try:
            client_sock, client_addr = server_sock.accept()
        except Exception:
            return
        ip = client_addr[0]
        if not self.rate_limiter.allow(ip):
            try:
                client_sock.close()
            except Exception:
                pass
            return
        threading.Thread(
            target=self._handle_tcp_conn,
            args=(client_sock, ip, port),
            daemon=True
        ).start()

    def _handle_tcp_conn(self, client_sock, ip, port):
        try:
            client_sock.settimeout(2)
            try:
                data = client_sock.recv(4096)  # Read more bytes for better fingerprinting
            except Exception:
                data = b""  # bare connection — no payload sent

            behaviors, threat, profile = self.ai_engine.analyze(
                ip, port, data if data else None, protocol='TCP'
            )

            # Tag as ghost even if data is empty — bare connect IS suspicious
            if "GHOST_HIT" not in behaviors:
                behaviors.append("GHOST_HIT")

            # If zero bytes received, tag explicitly  
            if not data:
                behaviors.append("BARE_CONNECT")

            log_connection(ip, port, "GHOST", threat, profile, behaviors)

        except Exception:
            pass
        finally:
            try:
                client_sock.close()
            except Exception:
                pass

    def _read_udp(self, sock, port):
        try:
            data, addr = sock.recvfrom(4096)
            ip = addr[0]
            if not self.rate_limiter.allow(ip):
                return
            behaviors, threat, profile = self.ai_engine.analyze(
                ip, port, data if data else None, protocol='UDP'
            )
            for tag in ("GHOST_HIT", "UDP_PROBE"):
                if tag not in behaviors:
                    behaviors.append(tag)
            log_connection(ip, port, "GHOST", threat, profile, behaviors)
        except Exception:
            pass


# Backward compatibility alias
GlobalSniffer = UniversalRawSniffer
