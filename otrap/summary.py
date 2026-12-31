

from __future__ import annotations
from .constants import C, _PROTO_COLOR, color
from .state import _ACTIVE_SERVERS

# ═══════════════════════════════════════════════════════════════
#  ACTIVE SUMMARY
# ═══════════════════════════════════════════════════════════════

def _active_summary() -> str:
    if not _ACTIVE_SERVERS:
        return color("no active listeners", C.DIM)
    parts = []
    for p, s in sorted(_ACTIVE_SERVERS.items()):
        pc = _PROTO_COLOR.get(s.protocol, C.WHITE)
        parts.append(color(f"{s.protocol}:{p}", pc))
    return "  ".join(parts)
