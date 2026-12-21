

from __future__ import annotations
from .deps import socket

# ═══════════════════════════════════════════════════════════════
#  SHARED SOCKET HELPERS
# ═══════════════════════════════════════════════════════════════

def _recv_safe(sock: socket.socket, max_bytes: int = 1024,
               timeout: float = 8.0) -> bytes:
    sock.settimeout(timeout)
    try:    return sock.recv(max_bytes)
    except: return b""


def _send_safe(sock: socket.socket, data: bytes):
    try:    sock.sendall(data)
    except: pass
