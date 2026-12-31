
from __future__ import annotations

from .interrupt import single_interrupt
from .deps import os, signal, sys
from .banner import banner
from .help import show_help
from .config import load_config, save_config
from .constants import C, CONF_FILE, TOOL_NAME, VERSION, color
from .helpers import clear, pause
from .menu import main_menu, run_self_test
from .state import _ACTIVE_SERVERS, _CFG, _STORAGE, _reinit_globals
from .storage_wizard import storage_wizard


# ═══════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def _parse_cli():
    import argparse
    ap = argparse.ArgumentParser(prog="OTrap", add_help=False)
    ap.add_argument("--self-test", dest="self_test", action="store_true")
    ap.add_argument("--help", "-h", action="store_true")
    ap.add_argument("--version", action="store_true")
    return ap.parse_known_args()[0]



def main_guard():
    single_interrupt()
    _args = _parse_cli()
    if getattr(_args, "version", False):
        print(f"{TOOL_NAME} {VERSION}"); raise SystemExit(0)
    if getattr(_args, "self_test", False):
        raise SystemExit(run_self_test())
    if getattr(_args, "help", False):
        banner()
        show_help()
        raise SystemExit(0)

    def _shutdown(sig=None, frame=None):
        print(color("\n\n  [!] Interrupt received — shutting down…", C.ORANGE))
        for srv in list(_ACTIVE_SERVERS.values()):
            srv.stop()
        try:
            _STORAGE.close()
        except Exception:
            pass
        print(color("  [✔] All listeners stopped — owlsec.org  🦉\n", C.GREEN))
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown)

    # ── Load or initialise config ─────────────────────────────
    first_run = not os.path.isfile(CONF_FILE)
    saved_cfg = load_config()
    _CFG.__dict__.update(saved_cfg.__dict__)

    try:
        if first_run:
            clear(); banner()
            print(color("  ★  Welcome to OTrap " + VERSION, C.CYAN + C.BOLD))
            print(color("  ★  First-run setup — let's configure your storage backend.", C.WHITE))
            print()
            sc           = storage_wizard()
            _CFG.storage = sc
            save_config(_CFG)
            pause()
        _reinit_globals()
        main_menu()
    except (KeyboardInterrupt, EOFError):
        _shutdown()
    except SystemExit:
        pass
    except Exception as e:
        print(color(f"\n  [✘] Fatal error: {e}", C.RED))
        import traceback; traceback.print_exc()
        sys.exit(1)
