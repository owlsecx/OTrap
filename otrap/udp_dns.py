

from __future__ import annotations
from .deps import Optional, Tuple, datetime, socket, threading
from .helpers import now_str
from .logging import log_event
from .state import _RATE_LIMITER

# ═══════════════════════════════════════════════════════════════
#  UDP DNS HONEYPOT
# ═══════════════════════════════════════════════════════════════

class DNSHoneypot:
    def __init__(self, ip: str, port: int = 53):
        self.ip          = ip
        self.port        = port
        self.running     = False
        self.connections = 0
        self.started_at  = ""
        self.protocol    = "DNS"
        self._sock:   Optional[socket.socket]    = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> Tuple[bool, str]:
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self.ip, self.port))
            self._sock.settimeout(1.0)
            self.running    = True
            self.started_at = now_str()
            self._thread    = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
            log_event(self.ip, self.port, "SERVER",
                      f"DNS honeypot UP on {self.ip}:{self.port}/UDP")
            return True, ""
        except OSError as e:
            return False, str(e)

    def _loop(self):
        _type_map = {1:"A", 2:"NS", 5:"CNAME", 12:"PTR",
                     15:"MX", 28:"AAAA", 255:"ANY"}
        while self.running:
            try:
                data, addr = self._sock.recvfrom(512)
                ip, port   = addr
                self.connections += 1
                if _RATE_LIMITER.is_blocked(ip):
                    continue
                try:
                    qname = self._parse_domain(data[12:]) if len(data) > 12 else "<empty>"
                    qtype = int.from_bytes(data[-4:-2], "big") if len(data) >= 4 else 0
                    qs    = _type_map.get(qtype, str(qtype))
                    msg   = f"Query: {qname} [{qs}]"
                    extra: dict = {"raw_bytes": len(data)}
                    if qtype == 255:
                        msg += " ★ Amplification risk"
                    log_event(ip, port, "DNS", msg, extra)
                except Exception:
                    log_event(ip, port, "DNS", f"Raw DNS probe ({len(data)}B)")
                # SERVFAIL response
                if len(data) >= 2:
                    resp = data[:2] + b"\x80\x02\x00\x01\x00\x00\x00\x00\x00\x00"
                    try: self._sock.sendto(resp, addr)
                    except Exception: pass
            except socket.timeout:
                continue
            except OSError:
                break

    @staticmethod
    def _parse_domain(data: bytes) -> str:
        parts, i = [], 0
        while i < len(data):
            ln = data[i]
            if ln == 0: break
            i += 1
            if i + ln > len(data): break
            parts.append(data[i:i+ln].decode("ascii", errors="ignore"))
            i += ln
        return ".".join(parts) or "<unknown>"

    def stop(self):
        self.running = False
        if self._sock:
            try: self._sock.close()
            except Exception: pass
        log_event(self.ip, self.port, "SERVER",
                  f"DNS honeypot DOWN — {self.connections} queries served")

    @property
    def uptime(self) -> str:
        if not self.started_at: return "—"
        try:
            delta = datetime.now() - datetime.strptime(self.started_at, "%Y-%m-%d %H:%M:%S")
            s = int(delta.total_seconds())
            h, r = divmod(s, 3600)
            m, s = divmod(r, 60)
            return f"{h:02d}:{m:02d}:{s:02d}"
        except Exception: return "—"
