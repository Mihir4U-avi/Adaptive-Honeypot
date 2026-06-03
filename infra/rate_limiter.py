"""
rate_limiter.py — Token Bucket Anti-DDoS Rate Limiter
=====================================================
Protects the honeypot from being overwhelmed by volumetric attacks.

Architecture:
  - Per-IP sliding window counter tracks connection velocity
  - If an IP exceeds RATE_LIMIT_MAX_PER_IP in the window → rate limited (logged but throttled)  
  - If an IP exceeds RATE_LIMIT_BLACKLIST_AT → auto-blacklisted for BLACKLIST_TTL seconds
  - Blacklisted IPs are silently dropped at the socket level (zero processing)
  - Thread-safe with minimal lock contention

Usage:
    from infra.rate_limiter import RateLimiter
    limiter = RateLimiter()
    
    if not limiter.allow(ip):
        client_socket.close()
        return
"""

import time
import threading
import collections
import os
import sys

# ── Path Setup ────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from infra.settings import (
    RATE_LIMIT_WINDOW,
    RATE_LIMIT_MAX_PER_IP,
    RATE_LIMIT_BLACKLIST_AT,
    RATE_LIMIT_BLACKLIST_TTL,
)


class RateLimiter:
    """
    Thread-safe per-IP rate limiter using sliding window counters.
    
    Performance: O(1) amortized for allow() checks.
    Memory: O(n) where n = unique IPs in the current window.
    """
    
    def __init__(self):
        # ip -> list of timestamps
        self._windows = collections.defaultdict(list)
        # ip -> blacklist expiry timestamp
        self._blacklist = {}
        self._lock = threading.Lock()
        self._stats = {
            'total_allowed': 0,
            'total_throttled': 0,
            'total_blacklisted': 0,
        }
        
        # Start background cleanup thread
        self._cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self._cleanup_thread.start()
    
    def allow(self, ip: str) -> bool:
        """
        Check if a connection from `ip` should be allowed.
        
        Returns:
            True  — connection is allowed, proceed normally
            False — connection is rate-limited or blacklisted, drop it
        """
        now = time.time()
        
        with self._lock:
            # 1. Check blacklist first (fastest path for known bad actors)
            if ip in self._blacklist:
                if now < self._blacklist[ip]:
                    self._stats['total_blacklisted'] += 1
                    return False
                else:
                    # Blacklist expired, remove it
                    del self._blacklist[ip]
            
            # 2. Record this connection timestamp
            self._windows[ip].append(now)
            
            # 3. Trim timestamps outside the window
            cutoff = now - RATE_LIMIT_WINDOW
            self._windows[ip] = [t for t in self._windows[ip] if t > cutoff]
            
            count = len(self._windows[ip])
            
            # 4. Check for blacklist threshold
            if count >= RATE_LIMIT_BLACKLIST_AT:
                self._blacklist[ip] = now + RATE_LIMIT_BLACKLIST_TTL
                self._stats['total_blacklisted'] += 1
                return False
            
            # 5. Check for rate limit threshold
            if count > RATE_LIMIT_MAX_PER_IP:
                self._stats['total_throttled'] += 1
                return False
            
            self._stats['total_allowed'] += 1
            return True
    
    def is_blacklisted(self, ip: str) -> bool:
        """Check if an IP is currently blacklisted."""
        with self._lock:
            if ip in self._blacklist:
                if time.time() < self._blacklist[ip]:
                    return True
                del self._blacklist[ip]
            return False
    
    def get_stats(self) -> dict:
        """Return rate limiter statistics."""
        with self._lock:
            return dict(self._stats)
    
    def get_blacklist(self) -> list:
        """Return list of currently blacklisted IPs with expiry times."""
        now = time.time()
        with self._lock:
            return [
                {"ip": ip, "expires_in": int(exp - now)}
                for ip, exp in self._blacklist.items()
                if exp > now
            ]
    
    def _cleanup_loop(self):
        """Background thread that periodically cleans up expired data."""
        while True:
            time.sleep(30)  # Run every 30 seconds
            now = time.time()
            cutoff = now - RATE_LIMIT_WINDOW
            
            with self._lock:
                # Clean expired blacklist entries
                expired = [ip for ip, exp in self._blacklist.items() if exp <= now]
                for ip in expired:
                    del self._blacklist[ip]
                
                # Clean empty window entries
                empty = [ip for ip, times in self._windows.items()
                         if not times or times[-1] < cutoff]
                for ip in empty:
                    del self._windows[ip]
