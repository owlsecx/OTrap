

from __future__ import annotations
from .deps import Path, json, shutil, sys
from .banner import banner
from .constants import C, VERSION, color
from .help import show_help
from .helpers import clear, err, nfo, now_str, ok, pause
from .modules import module_blocklist, module_export, module_live_monitor, module_multi_listener, module_settings, module_start_listener, module_statistics, module_stop_listener, module_view_log
from .protocols import PROTOCOL_HANDLERS
from .state import _ACTIVE_SERVERS, _CFG, _PROTO_COUNTS, _RATE_LIMITER, _STORAGE
from .summary import _active_summary

# ═══════════════════════════════════════════════════════════════
#  MAIN MENU
# ═══════════════════════════════════════════════════════════════


def run_self_test() -> int:
    """Offline sandboxed self-test — handler registry / config, no listeners."""
    banner()
    print(color("  OTrap Self-Test  (offline / no bind)", C.CYAN + C.BOLD))
    print()
    passed = failed = 0
    def check(name, cond):
        nonlocal passed, failed
        if cond:
            passed += 1; ok(name)
        else:
            failed += 1; err(name)

    check("PROTOCOL_HANDLERS has SSH", "SSH" in PROTOCOL_HANDLERS)
    check("PROTOCOL_HANDLERS has HTTP", "HTTP" in PROTOCOL_HANDLERS)
    check("At least 4 protocols", len(PROTOCOL_HANDLERS) >= 4)
    check("VERSION set", bool(VERSION))
    # Config dataclass round-trip in temp
    import tempfile
    sandbox = tempfile.mkdtemp(prefix="otrap_selftest_")
    try:
        cfg_path = Path(sandbox) / "cfg.json"
        sample = {"bind_ip": "127.0.0.1"}
        cfg_path.write_text(json.dumps(sample))
        check("Temp config write", cfg_path.exists())
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)
    print()
    if failed == 0:
        ok(f"ALL {passed} CHECKS PASSED — honeypot registry healthy.")
        return 0
    err(f"{failed} FAILED, {passed} passed.")
    return 1


def main_menu():
    while True:
        clear()
        banner()

        # Status bar
        total_ev = _PROTO_COUNTS.get("total", 0)
        blocked  = len(_RATE_LIMITER.get_blocked())
        print(color(f"  {now_str()}  |  Bind: {_CFG.bind_ip}  |  "
                    f"Events: {total_ev}  |  Blocked: {blocked}", C.DIM))
        print("  " + color("Active: ", C.DIM) + _active_summary())
        print()

        items = [
            ("1", "Start Listener  ", "Launch a single honeypot port",            C.GREEN),
            ("2", "Multi-Listener  ", "Start all configured ports at once",        C.CYAN),
            ("3", "Stop Listener   ", "Stop one or all active listeners",          C.RED),
            ("4", "View Log        ", "Browse and filter captured events",         C.YELLOW),
            ("5", "Live Monitor    ", "Real-time scrolling event feed",            C.MAGENTA),
            ("6", "Statistics      ", "Threat map · top IPs · charts",            C.ORANGE),
            ("7", "Export          ", "Save events as JSON / CSV / JSONL / Text / HTML",  C.BLUE),
            ("8", "Blocklist       ", "View / manage blocked IPs",                 C.RED),
            ("9", "Settings        ", "Storage · ports · timeouts · workers",      C.DIM + C.WHITE),
        ]
        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr) + "  " +
                  color(name, C.WHITE) + " " +
                  color("─ " + desc, C.DIM))
        print()
        print(color("  [H]", C.YELLOW) + color("  Help            ", C.WHITE) +
              color("─ Protocols · storage · threat levels · legal", C.DIM))
        print(color("  [0]", C.RED)    + color("  Exit", C.WHITE))
        print()
        print(color("─" * 78, C.CYAN))

        try:
            choice = input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            choice = "0"

        if choice == "0":
            if _ACTIVE_SERVERS:
                nfo("Stopping all listeners…")
                for srv in list(_ACTIVE_SERVERS.values()):
                    srv.stop()
                _ACTIVE_SERVERS.clear()
            _STORAGE.close()
            print(color("\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN))
            sys.exit(0)
        elif choice == "H": clear(); banner(); show_help(); pause()
        elif choice == "1": module_start_listener();  pause()
        elif choice == "2": module_multi_listener();  pause()
        elif choice == "3": module_stop_listener();   pause()
        elif choice == "4": module_view_log();         pause()
        elif choice == "5": module_live_monitor()
        elif choice == "6": module_statistics();       pause()
        elif choice == "7": module_export();           pause()
        elif choice == "8": module_blocklist();        pause()
        elif choice == "9": module_settings();         pause()
        else:
            err("Invalid option — press H for help.")
            pause()
