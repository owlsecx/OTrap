

from __future__ import annotations
from .deps import List, Tuple, json, os
from .constants import CONF_FILE
from .helpers import warn
from .storage_config import StorageConfig

# ═══════════════════════════════════════════════════════════════
#  CONFIG
# ═══════════════════════════════════════════════════════════════

class OTrapConfig:
    def __init__(self):
        self.bind_ip:              str  = "0.0.0.0"
        self.max_workers:          int  = 20
        self.conn_timeout:         int  = 15
        self.recv_bytes:           int  = 4096
        self.auto_block_threshold: int  = 30
        self.rate_limit_per_min:   int  = 60
        self.storage: StorageConfig     = StorageConfig()
        self.multi_ports: List[Tuple[int, str]] = [
            (22, "SSH"), (80, "HTTP"), (21, "FTP"), (23, "TELNET"),
        ]

    def to_dict(self) -> dict:
        return {
            "bind_ip":              self.bind_ip,
            "max_workers":          self.max_workers,
            "conn_timeout":         self.conn_timeout,
            "recv_bytes":           self.recv_bytes,
            "auto_block_threshold": self.auto_block_threshold,
            "rate_limit_per_min":   self.rate_limit_per_min,
            "storage":              self.storage.to_dict(),
            "multi_ports":          [[p, pr] for p, pr in self.multi_ports],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "OTrapConfig":
        cfg = cls()
        cfg.bind_ip              = d.get("bind_ip",              "0.0.0.0")
        cfg.max_workers          = d.get("max_workers",          20)
        cfg.conn_timeout         = d.get("conn_timeout",         15)
        cfg.recv_bytes           = d.get("recv_bytes",           4096)
        cfg.auto_block_threshold = d.get("auto_block_threshold", 30)
        cfg.rate_limit_per_min   = d.get("rate_limit_per_min",   60)
        cfg.storage = StorageConfig.from_dict(d.get("storage", {}))
        mp = d.get("multi_ports", [])
        if mp:
            cfg.multi_ports = [(int(p), str(pr)) for p, pr in mp]
        return cfg


def save_config(cfg: OTrapConfig):
    try:
        with open(CONF_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg.to_dict(), f, indent=2)
    except Exception as e:
        warn(f"Could not save config: {e}")


def load_config() -> OTrapConfig:
    if not os.path.isfile(CONF_FILE):
        return OTrapConfig()
    try:
        with open(CONF_FILE, encoding="utf-8") as f:
            return OTrapConfig.from_dict(json.load(f))
    except Exception:
        return OTrapConfig()
