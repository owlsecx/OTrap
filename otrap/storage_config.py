

from __future__ import annotations
from .deps import os

# ═══════════════════════════════════════════════════════════════
#  STORAGE CONFIG
# ═══════════════════════════════════════════════════════════════

class StorageConfig:
    TEXT   = "text"
    SQLITE = "sqlite"
    BOTH   = "both"

    def __init__(self):
        self.backend:   str = self.TEXT
        self.text_path: str = os.path.join(os.getcwd(), "otrap_events.log")
        self.db_path:   str = os.path.join(os.getcwd(), "otrap_events.db")
        self.rotate_mb: int = 50

    def to_dict(self) -> dict:
        return {
            "backend":   self.backend,
            "text_path": self.text_path,
            "db_path":   self.db_path,
            "rotate_mb": self.rotate_mb,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "StorageConfig":
        sc = cls()
        sc.backend   = d.get("backend",   cls.TEXT)
        sc.text_path = d.get("text_path", sc.text_path)
        sc.db_path   = d.get("db_path",   sc.db_path)
        sc.rotate_mb = d.get("rotate_mb", 50)
        return sc
