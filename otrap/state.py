

from __future__ import annotations
from .deps import Any, Dict, defaultdict, threading
from .config import OTrapConfig
from .rate_limiter import RateLimiter
from .storage import StorageManager

# ═══════════════════════════════════════════════════════════════
#  GLOBAL STATE  (initialized in entry point)
# ═══════════════════════════════════════════════════════════════

_CFG:            OTrapConfig     = OTrapConfig()
_STORAGE:        StorageManager  = StorageManager(_CFG.storage)
_RATE_LIMITER:   RateLimiter     = RateLimiter()
_ACTIVE_SERVERS: Dict[int, Any]  = {}
_STATE_LOCK:     threading.Lock  = threading.Lock()
_IP_COUNTS:      Dict[str, int]  = defaultdict(int)
_PROTO_COUNTS:   Dict[str, int]  = defaultdict(int)


def _reinit_globals():
    global _STORAGE, _RATE_LIMITER
    _STORAGE.close()
    _STORAGE      = StorageManager(_CFG.storage)
    _RATE_LIMITER = RateLimiter(_CFG.rate_limit_per_min, _CFG.auto_block_threshold)
