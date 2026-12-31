

from __future__ import annotations
from .deps import datetime, os
from .constants import C, _THREAT_COLOR, color

# ═══════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════

def clear():
    os.system("cls" if os.name == "nt" else "clear")


def pause():
    try:
        input(color("\n  [↩] Press Enter to continue...", C.YELLOW))
    except EOFError:
        pass


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ts_compact() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def print_header(title: str):
    print()
    print(color("─" * 78, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    print(color("─" * 78, C.CYAN))


def section(title: str):
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))


def row(key: str, val, width: int = 26, vc=None):
    vc  = vc or C.WHITE
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), vc))


def ok(msg):    print("  " + color("[✔]", C.GREEN)           + "  " + color(msg, C.WHITE))
def err(msg):   print("  " + color("[✘]", C.RED)             + "  " + color(msg, C.RED))
def warn(msg):  print("  " + color("[!]", C.ORANGE)          + "  " + color(msg, C.YELLOW))
def nfo(msg):   print("  " + color("[*]", C.CYAN)            + "  " + color(msg, C.DIM + C.WHITE))
def crit(msg):  print("  " + color("[CRITICAL]", C.RED+C.BOLD) + "  " + color(msg, C.RED))


def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        v = input(color("  [»] ", C.YELLOW) +              color(f"{label}{hint}: ", C.WHITE))
    except EOFError:
        v = ""
    v = v.strip()
    return v if v else default


def _prompt_int(label: str, default: int, mn: int = 1, mx: int = 65535) -> int:
    raw = _prompt(label, str(default))
    try:    return max(mn, min(mx, int(raw)))
    except: return default


def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    try:
        raw = input(color("  [»] ", C.YELLOW) +                color(f"{label} [{d}]: ", C.WHITE))
    except EOFError:
        raw = ""
    raw = raw.strip().lower()
    if not raw: return default
    return raw in ("y", "yes", "1", "true")


def _threat_level(count: int) -> str:
    if count >= 30: return "CRITICAL"
    if count >= 15: return "HIGH"
    if count >= 5:  return "MEDIUM"
    return "LOW"


def _threat_badge(level: str) -> str:
    syms = {"LOW": "◔", "MEDIUM": "◑", "HIGH": "◕", "CRITICAL": "●"}
    return color(f"{syms.get(level,'?')} {level:<8}", _THREAT_COLOR.get(level, C.WHITE))


def _mini_bar(count: int, maxv: int, width: int = 30, clr: str = C.CYAN) -> str:
    if maxv == 0: return ""
    filled = int(count / maxv * width)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)
