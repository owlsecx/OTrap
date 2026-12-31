

from __future__ import annotations
from .deps import Dict, os, re

# ═══════════════════════════════════════════════════════════════
#  CONSTANTS & COLORS
# ═══════════════════════════════════════════════════════════════

VERSION   = "v2.0.0"
TOOL_NAME = "OTrap"
CONF_FILE = os.path.expanduser("~/.otrap_config.json")


class C:
    RED     = "\033[91m";  GREEN   = "\033[92m";  YELLOW  = "\033[93m"
    CYAN    = "\033[96m";  WHITE   = "\033[97m";  BOLD    = "\033[1m"
    RESET   = "\033[0m";   MAGENTA = "\033[95m";  BLUE    = "\033[94m"
    DIM     = "\033[2m";   ORANGE  = "\033[38;5;208m";  UNDER = "\033[4m"


def color(text, clr) -> str:
    return clr + str(text) + C.RESET


def strip_colors(s: str) -> str:
    return re.sub(r'\033\[[0-9;]*m', '', s)


_PROTO_COLOR: Dict[str, str] = {
    "SSH":    C.CYAN,    "HTTP":   C.GREEN,   "HTTPS":  C.GREEN,
    "FTP":    C.YELLOW,  "TELNET": C.ORANGE,  "SMTP":   C.BLUE,
    "MYSQL":  C.MAGENTA, "REDIS":  C.RED,     "RDP":    C.ORANGE,
    "DNS":    C.CYAN,    "CUSTOM": C.WHITE,   "SERVER": C.DIM,
}

_THREAT_COLOR: Dict[str, str] = {
    "LOW":      C.GREEN,
    "MEDIUM":   C.YELLOW,
    "HIGH":     C.ORANGE,
    "CRITICAL": C.RED + C.BOLD,
}
