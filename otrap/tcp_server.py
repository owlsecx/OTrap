

from __future__ import annotations
from .deps import Callable, Optional, ThreadPoolExecutor, Tuple, datetime, socket, threading
from .helpers import now_str
from .logging import log_event
from .state import _RATE_LIMITER

# ═══════════════════════════════════════════════════════════════
#  TCP HONEYPOT SERVER
# ═══════════════════════════════════════════════════════════════

class HoneypotServer:
    def __init__(self, ip: str, port: int,
                 handler: Callable, protocol: str,
                 max_workers: int = 20):
        self.ip          = ip
        self.port        = port
        self.handler     = handler
        self.protocol    = protocol
        self.max_workers = max_workers
        self.running     = False
        self.connections = 0
        self.started_at  = ""
        self._sock:   Optional[socket.socket]       = None
        self._pool:   Optional[ThreadPoolExecutor]  = None
        self._thread: Optional[threading.Thread]    = None

    def start(self) -> Tuple[bool, str]:
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self.ip, self.port))
            self._sock.listen(20)
            self._pool      = ThreadPoolExecutor(max_workers=self.max_workers)
            self.running    = True
            self.started_at = now_str()
            self._thread    = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
            log_event(self.ip, self.port, "SERVER",
                      f"Honeypot UP — {self.protocol} on {self.ip}:{self.port}")
            return True, ""
        except OSError as e:
            self.running = False
            return False, str(e)

    def _loop(self):
        while self.running:
            try:
                self._sock.settimeout(1.0)
                client, addr = self._sock.accept()
                ip = addr[0]
                if _RATE_LIMITER.is_blocked(ip):
                    client.close()
                    continue
                if not _RATE_LIMITER.check_and_record(ip):
                    client.close()
                    continue
                self.connections += 1
                self._pool.submit(self.handler, client, addr)
            except socket.timeout:
                continue
            except OSError:
                break
            except Exception as e:
                if self.running:
                    log_event(self.ip, self.port, "SERVER", f"Accept error: {e}")
                break

    def stop(self):
        if not self.running:
            return
        self.running = False
        if self._pool:
            self._pool.shutdown(wait=False, cancel_futures=True)
        if self._sock:
            try: self._sock.close()
            except Exception: pass
        log_event(self.ip, self.port, "SERVER",
                  f"Honeypot DOWN — {self.protocol} served {self.connections} connections")

    @property
    def uptime(self) -> str:
        if not self.started_at: return "—"
        try:
            delta = datetime.now() - datetime.strptime(self.started_at, "%Y-%m-%d %H:%M:%S")
            s = int(delta.total_seconds())
            h, r = divmod(s, 3600)
            m, s = divmod(r, 60)
            return f"{h:02d}:{m:02d}:{s:02d}"
        except Exception:
            return "—"
