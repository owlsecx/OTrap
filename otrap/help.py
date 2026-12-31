

from __future__ import annotations
from .constants import C, TOOL_NAME, VERSION, color, strip_colors

# ═══════════════════════════════════════════════════════════════
#  HELP
# ═══════════════════════════════════════════════════════════════

def show_help():
    W = 74

    def _top():     return color("╔" + "═" * W + "╗", C.CYAN)
    def _bot():     return color("╚" + "═" * W + "╝", C.CYAN)
    def _div():     return color("╠" + "═" * W + "╣", C.CYAN)
    def _subdiv():  return color("╠" + "─" * W + "╣", C.CYAN)
    def _blank():   return color("║", C.CYAN) + " " * W + color("║", C.CYAN)

    def _head(t: str) -> str:
        raw = strip_colors(t)
        pad = W - len(raw)
        return color("║", C.CYAN) + t + " " * max(pad, 0) + color("║", C.CYAN)

    def _sec(title: str) -> str:
        t   = f"  ╔─ {title} "
        raw = strip_colors(t)
        pad = W - len(raw) - 1
        return color("║", C.CYAN) + color(t, C.YELLOW + C.BOLD) + " " * max(pad, 0) + color("║", C.CYAN)

    def _ln(text: str) -> str:
        t   = f"  │   {text}"
        raw = strip_colors(t)
        pad = W - len(raw) - 1
        return color("║", C.CYAN) + t + " " * max(pad, 0) + color("║", C.CYAN)

    out = [
        _top(),
        _head(color(f"  {TOOL_NAME}  ─  Advanced Defensive Honeypot  ─  Help & Reference  ─  {VERSION}", C.BOLD + C.WHITE)),
        _div(),
        _blank(),
        _sec("DESCRIPTION"),
        _ln(color("OTrap", C.CYAN + C.BOLD) + " lures and logs attackers by emulating real network services."),
        _ln("Every connection is timestamped, threat-scored by IP, and persisted to"),
        _ln("the storage backend of your choice: Text / SQLite / Both."),
        _ln("Rate-limiting and auto-blocklist protect your honeypot from log floods."),
        _blank(),
        _subdiv(),
        _sec("PROTOCOLS  (emulated services)"),
    ]

    protos = [
        ("SSH",    C.CYAN,    "22  ", "OpenSSH_8.9 banner  ·  login capture  ·  brute-force detection"),
        ("HTTP",   C.GREEN,   "80  ", "Apache/2.4 response  ·  full request + User-Agent logging"),
        ("HTTPS",  C.GREEN,   "443 ", "TLS-less probe  ·  scanner fingerprinting"),
        ("FTP",    C.YELLOW,  "21  ", "ProFTPD banner  ·  USER/PASS capture  ·  command replay"),
        ("TELNET", C.ORANGE,  "23  ", "Ubuntu 22.04 banner  ·  login credential capture"),
        ("SMTP",   C.BLUE,    "25  ", "Postfix ESMTP  ·  EHLO/AUTH/MAIL capture  ·  relay detection"),
        ("MySQL",  C.MAGENTA, "3306", "MySQL 8.0 handshake  ·  auth packet extraction"),
        ("Redis",  C.RED,     "6379", "Redis protocol  ·  AUTH/CONFIG/KEYS command logging"),
        ("RDP",    C.ORANGE,  "3389", "X.224 probe  ·  client cookie / domain extraction"),
        ("DNS",    C.CYAN,    "53  ", "UDP queries  ·  domain logging  ·  amplification alert"),
        ("Custom", C.WHITE,   "any ", "User-defined banner  ·  raw payload capture"),
    ]
    for name, clr, port, desc in protos:
        out.append(_ln(
            color(name.ljust(8), clr) +
            color(":" + port + "  ", C.DIM) +
            color(desc, C.DIM + C.WHITE)
        ))
    out.append(_blank())

    out += [
        _subdiv(),
        _sec("STORAGE BACKENDS  (chosen in Settings → Storage Wizard)"),
        _ln(color("[T]", C.YELLOW) + "  " + color("Text / JSONL ", C.WHITE) +
            color("  Line-delimited JSON — portable, grep-able, auto-rotated", C.DIM + C.WHITE)),
        _ln(color("[D]", C.CYAN)   + "  " + color("SQLite DB    ", C.WHITE) +
            color("  Structured queries, fast stats, rich filtering", C.DIM + C.WHITE)),
        _ln(color("[B]", C.GREEN)  + "  " + color("Both         ", C.WHITE) +
            color("  Write to Text + SQLite simultaneously", C.DIM + C.WHITE)),
        _ln(color("  ▸ Paths are fully configurable — any directory you have write access to.", C.DIM)),
        _blank(),
        _subdiv(),
        _sec("THREAT SCORING  (per source IP, computed automatically)"),
        _ln(color("● CRITICAL", C.RED + C.BOLD)  + "   30 +  events  ─  auto-added to blocklist"),
        _ln(color("◕ HIGH    ", C.ORANGE)         + "   15–29 events  ─  sustained brute-force"),
        _ln(color("◑ MEDIUM  ", C.YELLOW)         + "    5–14 events  ─  active scanning"),
        _ln(color("◔ LOW     ", C.GREEN)          + "    1–4  events  ─  initial probe"),
        _blank(),
        _subdiv(),
        _sec("MAIN MENU REFERENCE"),
        _ln(color("[1]", C.GREEN)    + "  Start Listener   " + color("Launch a single honeypot port interactively", C.DIM + C.WHITE)),
        _ln(color("[2]", C.CYAN)     + "  Multi-Listener   " + color("Start all configured ports at once", C.DIM + C.WHITE)),
        _ln(color("[3]", C.RED)      + "  Stop Listener    " + color("Stop one or all running listeners", C.DIM + C.WHITE)),
        _ln(color("[4]", C.YELLOW)   + "  View Log         " + color("Filter / browse events with paging", C.DIM + C.WHITE)),
        _ln(color("[5]", C.MAGENTA)  + "  Live Monitor     " + color("Real-time scrolling event feed", C.DIM + C.WHITE)),
        _ln(color("[6]", C.ORANGE)   + "  Statistics       " + color("Threat map · top IPs · protocol chart · passwords", C.DIM + C.WHITE)),
        _ln(color("[7]", C.BLUE)     + "  Export           " + color("JSON / CSV / JSONL / Text / HTML — you choose path", C.DIM + C.WHITE)),
        _ln(color("[8]", C.RED)      + "  Blocklist        " + color("View / add / remove / clear blocked IPs", C.DIM + C.WHITE)),
        _ln(color("[9]", C.DIM + C.WHITE) + "  Settings     " + color("Ports · storage · timeouts · workers", C.DIM + C.WHITE)),
        _ln(color("[H]", C.YELLOW)   + "  Help             " + color("This screen", C.DIM + C.WHITE)),
        _ln(color("[0]", C.RED)      + "  Exit             " + color("Gracefully stop all listeners and quit", C.DIM + C.WHITE)),
        _blank(),
        _subdiv(),
        _sec("LEGAL NOTICE"),
        _ln("Deploy ONLY on systems you own or have written authorization to test."),
        _ln("Credential capture may be subject to CFAA, GDPR, or local laws."),
        _ln("The author assumes NO liability for any misuse of this tool."),
        _ln(color(f"owlsec.org  ·  khaled.s.haddad  ·  OTrap {VERSION}  ·  2026", C.DIM)),
        _blank(),
        _bot(),
    ]

    print()
    for line in out:
        print(line)
    print()
