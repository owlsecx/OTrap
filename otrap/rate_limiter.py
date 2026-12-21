

from __future__ import annotations
from .deps import Dict, List, defaultdict, threading, time

# ═══════════════════════════════════════════════════════════════
#  RATE LIMITER
# ═══════════════════════════════════════════════════════════════

class RateLimiter:
    def __init__(self, max_per_min: int = 60, auto_block_at: int = 30):
        self._counts:  Dict[str, List[float]] = defaultdict(list)
        self._blocked: set = set()
        self._lock     = threading.Lock()
        self.max_per_min   = max_per_min
        self.auto_block_at = auto_block_at

    def is_blocked(self, ip: str) -> bool:
        with self._lock:
            return ip in self._blocked

    def check_and_record(self, ip: str) -> bool:
        """Returns True if allowed, False if rate-limited or blocked."""
        with self._lock:
            if ip in self._blocked:
                return False
            now = time.time()
            self._counts[ip] = [t for t in self._counts[ip] if now - t < 60]
            self._counts[ip].append(now)
            return len(self._counts[ip]) <= self.max_per_min

    def maybe_auto_block(self, ip: str, total_events: int) -> bool:
        """Auto-block if total events exceed threshold. Returns True if blocked."""
        if total_events >= self.auto_block_at:
            with self._lock:
                if ip not in self._blocked:
                    self._blocked.add(ip)
                    return True
        return False

    def block(self, ip: str):
        with self._lock: self._blocked.add(ip)

    def unblock(self, ip: str):
        with self._lock: self._blocked.discard(ip)

    def clear_blocked(self):
        with self._lock: self._blocked.clear()

    def get_blocked(self) -> List[str]:
        with self._lock: return sorted(self._blocked)
