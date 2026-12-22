

from __future__ import annotations
from .deps import List, Optional, json, os, sqlite3, threading
from .constants import C, color
from .helpers import ts_compact
from .storage_config import StorageConfig

# ═══════════════════════════════════════════════════════════════
#  STORAGE MANAGER
# ═══════════════════════════════════════════════════════════════

def _safe_event(entry):
    event = dict(entry)
    if event.get("password"):
        event["password"] = "[REDACTED]"
    if event.get("path"):
        event["path"] = "[REDACTED]"
        event["message"] = "Request: [REDACTED]"
    return event


class StorageManager:
    _SCHEMA = """
    CREATE TABLE IF NOT EXISTS events (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp  TEXT    NOT NULL,
        protocol   TEXT    NOT NULL,
        src_ip     TEXT    NOT NULL,
        src_port   INTEGER,
        message    TEXT,
        username   TEXT,
        password   TEXT,
        user_agent TEXT,
        raw_bytes  INTEGER,
        threat     TEXT,
        extra_json TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_ip    ON events(src_ip);
    CREATE INDEX IF NOT EXISTS idx_ts    ON events(timestamp);
    CREATE INDEX IF NOT EXISTS idx_proto ON events(protocol);
    CREATE INDEX IF NOT EXISTS idx_threat ON events(threat);
    """

    def __init__(self, cfg: StorageConfig):
        self._cfg  = cfg
        self._lock = threading.Lock()
        self._db:  Optional[sqlite3.Connection] = None
        if cfg.backend in (StorageConfig.SQLITE, StorageConfig.BOTH):
            self._init_db()

    def _init_db(self):
        try:
            db_dir = os.path.dirname(os.path.abspath(self._cfg.db_path))
            os.makedirs(db_dir, exist_ok=True)
            self._db = sqlite3.connect(
                self._cfg.db_path, check_same_thread=False, timeout=10)
            self._db.executescript(self._SCHEMA)
            self._db.commit()
        except Exception as e:
            print(color(f"  [!] SQLite init failed: {e} — falling back to text.", C.ORANGE))
            self._cfg.backend = StorageConfig.TEXT

    def write(self, entry: dict):
        entry = _safe_event(entry)
        with self._lock:
            if self._cfg.backend in (StorageConfig.TEXT, StorageConfig.BOTH):
                self._write_text(entry)
            if self._cfg.backend in (StorageConfig.SQLITE, StorageConfig.BOTH):
                self._write_db(entry)

    def _write_text(self, entry: dict):
        try:
            path    = self._cfg.text_path
            txt_dir = os.path.dirname(os.path.abspath(path))
            os.makedirs(txt_dir, exist_ok=True)
            if os.path.isfile(path):
                if os.path.getsize(path) > self._cfg.rotate_mb * 1024 * 1024:
                    rotated = path + "." + ts_compact() + ".bak"
                    try: os.rename(path, rotated)
                    except Exception: pass
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def _write_db(self, entry: dict):
        if not self._db:
            return
        try:
            known = {"timestamp","protocol","src_ip","src_port",
                     "message","username","password","user_agent","raw_bytes","threat"}
            extra = {k: v for k, v in entry.items() if k not in known}
            self._db.execute("""
                INSERT INTO events
                (timestamp,protocol,src_ip,src_port,message,
                 username,password,user_agent,raw_bytes,threat,extra_json)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """, (
                entry.get("timestamp"), entry.get("protocol"),
                entry.get("src_ip"),    entry.get("src_port"),
                entry.get("message"),   entry.get("username"),
                entry.get("password"),  entry.get("user_agent"),
                entry.get("raw_bytes"), entry.get("threat"),
                json.dumps(extra) if extra else None,
            ))
            self._db.commit()
        except Exception:
            pass

    def read_events(self, limit: int = 1000,
                    proto_filter: str = "",
                    ip_filter: str = "") -> List[dict]:
        with self._lock:
            if self._cfg.backend in (StorageConfig.SQLITE, StorageConfig.BOTH) and self._db:
                return self._read_db(limit, proto_filter, ip_filter)
            return self._read_text(limit, proto_filter, ip_filter)

    def _read_text(self, limit, proto_filter, ip_filter) -> List[dict]:
        path = self._cfg.text_path
        if not os.path.isfile(path):
            return []
        events = []
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line: continue
                try:
                    e = json.loads(line)
                    if proto_filter and e.get("protocol", "") != proto_filter: continue
                    if ip_filter    and e.get("src_ip",   "") != ip_filter:    continue
                    events.append(e)
                except Exception:
                    pass
        return events[-limit:]

    def _read_db(self, limit, proto_filter, ip_filter) -> List[dict]:
        clauses, params = [], []
        if proto_filter:
            clauses.append("protocol = ?"); params.append(proto_filter)
        if ip_filter:
            clauses.append("src_ip = ?");   params.append(ip_filter)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)
        try:
            cur  = self._db.execute(
                f"SELECT * FROM events {where} ORDER BY id DESC LIMIT ?", params)
            cols = [c[0] for c in cur.description]
            rows = cur.fetchall()
            return [dict(zip(cols, r)) for r in reversed(rows)]
        except Exception:
            return []

    def count_events(self) -> int:
        with self._lock:
            if self._cfg.backend in (StorageConfig.SQLITE, StorageConfig.BOTH) and self._db:
                try:
                    return self._db.execute(
                        "SELECT COUNT(*) FROM events").fetchone()[0]
                except Exception:
                    pass
            path = self._cfg.text_path
            if not os.path.isfile(path):
                return 0
            return sum(1 for _ in open(path, encoding="utf-8", errors="ignore"))

    def log_path_info(self) -> str:
        cfg = self._cfg
        if cfg.backend == StorageConfig.TEXT:
            return f"Text → {cfg.text_path}"
        if cfg.backend == StorageConfig.SQLITE:
            return f"SQLite → {cfg.db_path}"
        return f"Both → {cfg.text_path}  &  {cfg.db_path}"

    def close(self):
        if self._db:
            try:  self._db.close()
            except Exception: pass
