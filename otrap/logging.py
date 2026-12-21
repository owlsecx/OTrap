

from __future__ import annotations
from .deps import Optional
from .constants import C, _PROTO_COLOR, _THREAT_COLOR, color
from .helpers import _threat_level, crit, now_str
from .state import _IP_COUNTS, _PROTO_COUNTS, _RATE_LIMITER, _STATE_LOCK, _STORAGE

# ═══════════════════════════════════════════════════════════════
#  LOGGING
# ═══════════════════════════════════════════════════════════════

def log_event(src_ip: str, src_port: int, protocol: str, message: str,
              extra: Optional[dict] = None):
    """Thread-safe event logger with threat scoring and auto-block."""
    ts  = now_str()
    pc  = _PROTO_COLOR.get(protocol.upper(), C.WHITE)
    tag = color(f"[{protocol.upper():7s}]", pc)

    with _STATE_LOCK:
        if protocol.upper() not in ("SERVER",):
            _IP_COUNTS[src_ip] += 1
        _PROTO_COUNTS[f"proto:{protocol.upper()}"] += 1
        _PROTO_COUNTS["total"] += 1
        count = _IP_COUNTS[src_ip]

    threat = _threat_level(count)
    tc     = _THREAT_COLOR.get(threat, C.WHITE)

    # Auto-block on CRITICAL
    if _RATE_LIMITER.maybe_auto_block(src_ip, count):
        crit(f"AUTO-BLOCKED {src_ip} — {count} events (CRITICAL threshold)")

    line = (f"  {color(ts[:19], C.DIM)}  {tag}  "
            f"{color(src_ip, C.WHITE)}:{color(str(src_port), C.DIM)}  "
            f"{color(message[:90], C.DIM + C.WHITE)}  "
            f"{color(f'[{threat}]', tc)}")
    print(line)

    entry: dict = {
        "timestamp": ts,
        "protocol":  protocol.upper(),
        "src_ip":    src_ip,
        "src_port":  src_port,
        "message":   message,
        "threat":    threat,
    }
    if extra:
        entry.update(extra)
    _STORAGE.write(entry)
