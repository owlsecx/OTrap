

from __future__ import annotations
from .deps import Optional, os
from .banner import banner
from .constants import C, color
from .helpers import _prompt, _prompt_int, clear, nfo, ok, print_header, section, warn
from .storage_config import StorageConfig

# ═══════════════════════════════════════════════════════════════
#  STORAGE WIZARD
# ═══════════════════════════════════════════════════════════════

def _ensure_dir(path: str, fallback: str, label: str) -> str:
    """Create the parent directory of path; if it cannot be created, keep the previous path."""
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        return path
    except OSError as e:
        warn(f"Cannot use {label} path {path}: {e}. Keeping {fallback}")
        try:
            os.makedirs(os.path.dirname(os.path.abspath(fallback)), exist_ok=True)
        except OSError:
            pass
        return fallback


def storage_wizard(current: Optional[StorageConfig] = None) -> StorageConfig:
    clear(); banner()
    print_header("Storage Setup Wizard")
    print()
    nfo("Choose where OTrap saves captured events.")
    nfo("You can re-run this wizard anytime from Settings → Storage.")
    print()

    print(color("  ┌─ Available Backends", C.YELLOW + C.BOLD))
    backends = [
        ("[T]", C.YELLOW, "Text / JSONL  ",
         "Append-mode line-delimited JSON — portable, grep-able, auto-rotated"),
        ("[D]", C.CYAN,   "SQLite DB     ",
         "Structured SQL queries, fast filtering, exportable"),
        ("[B]", C.GREEN,  "Both          ",
         "Write to Text + SQLite simultaneously (recommended)"),
    ]
    for badge, clr, name, desc in backends:
        print("  " + color("│", C.YELLOW) + "  " +
              color(badge, clr) + "  " +
              color(name, C.WHITE) +
              color(desc, C.DIM))
    print()

    raw = _prompt("Select backend [T/D/B]",
                  "B" if current is None else current.backend[0].upper()).upper()
    if raw == "D":
        backend = StorageConfig.SQLITE
    elif raw == "B":
        backend = StorageConfig.BOTH
    else:
        backend = StorageConfig.TEXT

    sc = current or StorageConfig()
    sc.backend = backend

    section("Configure Paths")

    if backend in (StorageConfig.TEXT, StorageConfig.BOTH):
        prev = sc.text_path
        sc.text_path = _ensure_dir(_prompt("Text log file path", sc.text_path), prev, "text log")

    if backend in (StorageConfig.SQLITE, StorageConfig.BOTH):
        prev = sc.db_path
        sc.db_path = _ensure_dir(_prompt("SQLite database path", sc.db_path), prev, "SQLite database")

    sc.rotate_mb = _prompt_int("Rotate text log when it exceeds (MB)", sc.rotate_mb, mn=1, mx=5000)

    print()
    ok(f"Backend   : {color(backend.upper(), C.CYAN)}")
    if backend in (StorageConfig.TEXT, StorageConfig.BOTH):
        ok(f"Text log  : {sc.text_path}")
    if backend in (StorageConfig.SQLITE, StorageConfig.BOTH):
        ok(f"SQLite DB : {sc.db_path}")
    return sc
