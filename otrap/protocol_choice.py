

from __future__ import annotations
from .deps import Tuple
from .constants import C, _PROTO_COLOR, color
from .helpers import _prompt, _prompt_int
from .protocols import DEFAULT_PORTS, PROTOCOL_HANDLERS
from .state import _ACTIVE_SERVERS

# ═══════════════════════════════════════════════════════════════
#  PROTOCOL CHOICE HELPER
# ═══════════════════════════════════════════════════════════════

def _proto_choice() -> Tuple[str, int]:
    all_protos = list(PROTOCOL_HANDLERS.keys()) + ["DNS", "CUSTOM"]
    print()
    print(color("  ┌─ Available Protocols", C.YELLOW + C.BOLD))
    for p in all_protos:
        pc   = _PROTO_COLOR.get(p, C.WHITE)
        dp   = DEFAULT_PORTS.get(p, 0)
        port_hint = f":{dp}" if dp else ":?"
        active = p in {srv.protocol for srv in _ACTIVE_SERVERS.values()}
        badge  = color(" ●", C.GREEN) if active else ""
        print("  " + color("│", C.YELLOW) + "  " +
              color(p.ljust(8), pc) + color(port_hint.ljust(7), C.DIM) + badge)
    print()

    proto = _prompt("Protocol", "SSH").upper()
    if proto not in all_protos:
        proto = "CUSTOM"
    default_port = DEFAULT_PORTS.get(proto, 8080)
    port         = _prompt_int("Port", default_port, mn=1, mx=65535)
    return proto, port
