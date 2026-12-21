

from __future__ import annotations
from .deps import Callable, Dict, List, Tuple, base64, socket
from .logging import log_event
from .socket_helpers import _recv_safe, _send_safe
from .state import _CFG

# ═══════════════════════════════════════════════════════════════
#  PROTOCOL HANDLERS
# ═══════════════════════════════════════════════════════════════

# ── SSH ──────────────────────────────────────────────────────
def handle_ssh(sock: socket.socket, addr: Tuple[str, int]):
    ip, port = addr
    proto    = "SSH"
    try:
        sock.settimeout(_CFG.conn_timeout)
        _send_safe(sock, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
        log_event(ip, port, proto, "Connection — SSH banner sent")

        # Absorb key exchange init from real clients
        client_init = _recv_safe(sock, 1024, 6.0)

        _send_safe(sock, b"login: ")
        username = _recv_safe(sock, 256, 8.0).decode("utf-8", errors="ignore").strip()

        _send_safe(sock, b"Password: ")
        password = _recv_safe(sock, 256, 8.0).decode("utf-8", errors="ignore").strip()

        if username or password:
            log_event(ip, port, proto, f"Login attempt: {username!r}",
                      {"username": username[:64], "password": password[:64]})
        _send_safe(sock, b"\r\nPermission denied, please try again.\r\n")

    except socket.timeout:
        log_event(ip, port, proto, "Connection timed out")
    except Exception as e:
        log_event(ip, port, proto, f"Handler error: {e}")
    finally:
        sock.close()


# ── HTTP / HTTPS ──────────────────────────────────────────────
_HTTP_BODY = (b"<html><head><title>404 Not Found</title></head>"
              b"<body><h1>Not Found</h1>"
              b"<p>The requested URL was not found on this server.</p>"
              b"<hr><address>Apache/2.4.57 (Ubuntu)</address></body></html>")

_HTTP_HEADER = (
    f"HTTP/1.1 404 Not Found\r\n"
    f"Server: Apache/2.4.57 (Ubuntu)\r\n"
    f"Content-Type: text/html; charset=utf-8\r\n"
    f"Content-Length: {len(_HTTP_BODY)}\r\n"
    f"Connection: close\r\n\r\n"
).encode()

_HTTP_RESPONSE = _HTTP_HEADER + _HTTP_BODY


def handle_http(sock: socket.socket, addr: Tuple[str, int],
                proto: str = "HTTP"):
    ip, port = addr
    try:
        sock.settimeout(_CFG.conn_timeout)
        raw  = _recv_safe(sock, _CFG.recv_bytes, 8.0)
        req  = raw.decode("utf-8", errors="ignore")
        first = req.splitlines()[0].strip() if req.strip() else "<empty>"

        ua   = ""
        path = ""
        for line in req.splitlines():
            ll = line.lower()
            if ll.startswith("user-agent:"):
                ua   = line[11:].strip()[:120]
            if ll.startswith("get ") or ll.startswith("post ") or ll.startswith("head "):
                parts = line.split()
                if len(parts) >= 2:
                    path = parts[1][:80]

        log_event(ip, port, proto, f"Request: {first[:80]}",
                  {"user_agent": ua, "raw_bytes": len(raw), "path": path})
        _send_safe(sock, _HTTP_RESPONSE)

    except socket.timeout:
        log_event(ip, port, proto, "Connection timed out")
    except Exception as e:
        log_event(ip, port, proto, f"Handler error: {e}")
    finally:
        sock.close()


def handle_https(sock: socket.socket, addr: Tuple[str, int]):
    handle_http(sock, addr, proto="HTTPS")


# ── FTP ───────────────────────────────────────────────────────
def handle_ftp(sock: socket.socket, addr: Tuple[str, int]):
    ip, port = addr
    proto    = "FTP"
    try:
        sock.settimeout(_CFG.conn_timeout)
        _send_safe(sock, b"220 ProFTPD 1.3.8 Server (ProFTPD Default Installation) "
                         b"[::ffff:127.0.0.1]\r\n")
        log_event(ip, port, proto, "Connection — FTP banner sent")

        username = ""
        for _ in range(10):
            line = _recv_safe(sock, 512, 8.0).decode("utf-8", errors="ignore").strip()
            if not line: break
            cmd = line.split()[0].upper() if line.split() else ""

            if cmd == "USER":
                username = line[4:].strip()
                _send_safe(sock, b"331 Password required for " +
                           username.encode(errors="replace") + b"\r\n")
            elif cmd == "PASS":
                password = line[4:].strip()
                _send_safe(sock, b"530 Login incorrect.\r\n")
                log_event(ip, port, proto, f"Login attempt: {username!r}",
                          {"username": username[:64], "password": password[:64]})
                break
            elif cmd == "QUIT":
                _send_safe(sock, b"221 Goodbye.\r\n")
                break
            elif cmd == "SYST":
                _send_safe(sock, b"215 UNIX Type: L8\r\n")
            elif cmd == "FEAT":
                _send_safe(sock, b"211-Features:\r\n AUTH TLS\r\n PASV\r\n 211 End\r\n")
            else:
                _send_safe(sock, b"500 Unknown command.\r\n")

    except socket.timeout:
        log_event(ip, port, proto, "Connection timed out")
    except Exception as e:
        log_event(ip, port, proto, f"Handler error: {e}")
    finally:
        sock.close()


# ── TELNET ────────────────────────────────────────────────────
_TELNET_BANNER = (
    b"\xff\xfd\x01\xff\xfd\x03\xff\xfb\x01"   # IAC negotiation
    b"\r\nUbuntu 22.04.3 LTS\r\n"
    b"Kernel 5.15.0-91-generic on x86_64\r\n\r\n"
    b"login: "
)


def handle_telnet(sock: socket.socket, addr: Tuple[str, int]):
    ip, port = addr
    proto    = "TELNET"
    try:
        sock.settimeout(_CFG.conn_timeout)
        _send_safe(sock, _TELNET_BANNER)
        log_event(ip, port, proto, "Connection — Telnet banner sent")

        username = _recv_safe(sock, 256, 8.0).decode("utf-8", errors="ignore").strip()
        _send_safe(sock, b"\r\nPassword: ")
        password = _recv_safe(sock, 256, 8.0).decode("utf-8", errors="ignore").strip()

        if username or password:
            log_event(ip, port, proto, f"Login attempt: {username!r}",
                      {"username": username[:64], "password": password[:64]})
        _send_safe(sock, b"\r\nLogin incorrect\r\n\r\n")

    except socket.timeout:
        log_event(ip, port, proto, "Connection timed out")
    except Exception as e:
        log_event(ip, port, proto, f"Handler error: {e}")
    finally:
        sock.close()


# ── SMTP ──────────────────────────────────────────────────────
def handle_smtp(sock: socket.socket, addr: Tuple[str, int]):
    ip, port = addr
    proto    = "SMTP"
    try:
        sock.settimeout(_CFG.conn_timeout)
        _send_safe(sock, b"220 mail.ubuntu.local ESMTP Postfix (Ubuntu)\r\n")
        log_event(ip, port, proto, "Connection — SMTP banner sent")

        auth_user = auth_pass = mail_from = ""
        for _ in range(20):
            line = _recv_safe(sock, 512, 8.0).decode("utf-8", errors="ignore").strip()
            if not line: break
            cmd  = line.split()[0].upper() if line.split() else ""

            if cmd in ("EHLO", "HELO"):
                domain = line[5:].strip()
                log_event(ip, port, proto, f"EHLO: {domain[:60]}")
                _send_safe(sock,
                    b"250-mail.ubuntu.local\r\n"
                    b"250-PIPELINING\r\n250-SIZE 10240000\r\n"
                    b"250-AUTH PLAIN LOGIN\r\n250 STARTTLS\r\n")
            elif cmd == "AUTH":
                _send_safe(sock, b"334 VXNlcm5hbWU6\r\n")   # base64("Username:")
                ub64 = _recv_safe(sock, 256, 6.0).decode("utf-8", errors="ignore").strip()
                _send_safe(sock, b"334 UGFzc3dvcmQ6\r\n")   # base64("Password:")
                pb64 = _recv_safe(sock, 256, 6.0).decode("utf-8", errors="ignore").strip()
                try:
                    auth_user = base64.b64decode(ub64 + "==").decode("utf-8", errors="ignore").strip()
                    auth_pass = base64.b64decode(pb64 + "==").decode("utf-8", errors="ignore").strip()
                except Exception:
                    auth_user, auth_pass = ub64, pb64
                _send_safe(sock, b"535 5.7.8 Error: authentication failed\r\n")
                log_event(ip, port, proto, f"AUTH attempt: {auth_user!r}",
                          {"username": auth_user[:64], "password": auth_pass[:64]})
                break
            elif cmd == "MAIL":
                mail_from = line[10:].strip()
                _send_safe(sock, b"250 2.1.0 Ok\r\n")
                log_event(ip, port, proto, f"MAIL FROM: {mail_from[:80]}")
            elif cmd == "RCPT":
                rcpt = line[8:].strip()
                _send_safe(sock, b"550 5.1.1 Relay access denied\r\n")
                log_event(ip, port, proto, f"RCPT TO: {rcpt[:80]} (relay denied)")
            elif cmd == "QUIT":
                _send_safe(sock, b"221 2.0.0 Bye\r\n")
                break
            elif cmd == "VRFY":
                _send_safe(sock, b"252 2.1.5 Send some mail, I'll try my best\r\n")
            else:
                _send_safe(sock, b"502 5.5.2 Error: command not recognized\r\n")

    except socket.timeout:
        log_event(ip, port, proto, "Connection timed out")
    except Exception as e:
        log_event(ip, port, proto, f"Handler error: {e}")
    finally:
        sock.close()


# ── MySQL ─────────────────────────────────────────────────────
def handle_mysql(sock: socket.socket, addr: Tuple[str, int]):
    ip, port = addr
    proto    = "MYSQL"
    try:
        sock.settimeout(_CFG.conn_timeout)
        # MySQL 8.0 initial handshake packet
        auth_data = b"\x40\x3f\x59\x2c\x60\x5b\x75\x47\x21\x4e\x34\x58\x00"
        version   = b"8.0.32-OTrap\x00"
        handshake = (
            b"\x0a" + version +
            b"\x01\x00\x00\x00" + auth_data[:8] + b"\x00" +
            b"\xff\xf7\x21\x02\x00\xff\xc1\x15" + b"\x00" * 10 +
            auth_data[8:] + b"caching_sha2_password\x00"
        )
        pkt_len = len(handshake).to_bytes(3, "little") + b"\x00"
        _send_safe(sock, pkt_len + handshake)
        log_event(ip, port, proto, "Connection — MySQL handshake sent")

        raw = _recv_safe(sock, 1024, 8.0)
        username = ""
        if raw and len(raw) > 36:
            try:
                offset   = 4 + 4 + 4 + 1 + 23
                rest     = raw[offset:]
                null_pos = rest.find(b"\x00")
                username = rest[:null_pos].decode("utf-8", errors="ignore") if null_pos > 0 else ""
            except Exception:
                pass
        if username:
            log_event(ip, port, proto, f"Auth attempt — user: {username!r}",
                      {"username": username[:64]})
        # ERR packet: Access denied
        err_body = b"\xff\x15\x04#28000Access denied for user (using password: YES)"
        err_pkt  = len(err_body).to_bytes(3, "little") + b"\x02" + err_body
        _send_safe(sock, err_pkt)

    except socket.timeout:
        log_event(ip, port, proto, "Connection timed out")
    except Exception as e:
        log_event(ip, port, proto, f"Handler error: {e}")
    finally:
        sock.close()


# ── Redis ─────────────────────────────────────────────────────
def handle_redis(sock: socket.socket, addr: Tuple[str, int]):
    ip, port = addr
    proto    = "REDIS"
    try:
        sock.settimeout(_CFG.conn_timeout)
        log_event(ip, port, proto, "Connection established — awaiting Redis command")
        cmds_seen: List[str] = []

        for _ in range(12):
            raw = _recv_safe(sock, 512, 8.0)
            if not raw: break
            line = raw.decode("utf-8", errors="ignore").strip()
            if not line: break
            cmds_seen.append(line[:60])
            cmd_upper = line.upper()

            if "AUTH" in cmd_upper:
                parts    = line.split()
                password = parts[-1] if len(parts) > 1 else ""
                log_event(ip, port, proto, f"AUTH attempt",
                          {"password": password[:64]})
                _send_safe(sock, b"-WRONGPASS invalid username-password pair or user is disabled.\r\n")
            elif "CONFIG" in cmd_upper:
                log_event(ip, port, proto, f"CONFIG probe: {line[:60]}")
                _send_safe(sock, b"-NOAUTH Authentication required.\r\n")
            elif any(k in cmd_upper for k in ("KEYS", "SCAN", "INFO", "DBSIZE")):
                _send_safe(sock, b"-NOAUTH Authentication required.\r\n")
            elif "QUIT" in cmd_upper:
                _send_safe(sock, b"+OK\r\n")
                break
            else:
                _send_safe(sock, b"-NOAUTH Authentication required.\r\n")

        if len(cmds_seen) > 1:
            log_event(ip, port, proto, f"Command sequence: {'; '.join(cmds_seen[:3])}")

    except socket.timeout:
        log_event(ip, port, proto, "Connection timed out")
    except Exception as e:
        log_event(ip, port, proto, f"Handler error: {e}")
    finally:
        sock.close()


# ── RDP ───────────────────────────────────────────────────────
def handle_rdp(sock: socket.socket, addr: Tuple[str, int]):
    ip, port = addr
    proto    = "RDP"
    try:
        sock.settimeout(_CFG.conn_timeout)
        log_event(ip, port, proto, "Connection — RDP probe detected")
        raw = _recv_safe(sock, 1024, 8.0)
        if raw:
            try:
                text = raw.decode("utf-8", errors="ignore")
                ci   = text.find("Cookie: mstshash=")
                if ci >= 0:
                    cookie = text[ci + 17: text.find("\r\n", ci)][:60]
                    log_event(ip, port, proto, f"RDP cookie: {cookie}",
                              {"username": cookie})
                else:
                    log_event(ip, port, proto,
                              f"RDP negotiation packet ({len(raw)} bytes)")
            except Exception:
                pass
        # X.224 Connection Confirm — SSL/TLS required (deny)
        rdp_deny = bytes([
            0x03, 0x00, 0x00, 0x13, 0x0e,
            0xd0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x02, 0xf0, 0x80, 0x03, 0x00, 0x00, 0x08, 0x01,
        ])
        _send_safe(sock, rdp_deny)

    except socket.timeout:
        log_event(ip, port, proto, "Connection timed out")
    except Exception as e:
        log_event(ip, port, proto, f"Handler error: {e}")
    finally:
        sock.close()


# ── CUSTOM ────────────────────────────────────────────────────
def make_custom_handler(banner_bytes: bytes, proto: str = "CUSTOM") -> Callable:
    def handle_custom(sock: socket.socket, addr: Tuple[str, int]):
        ip, port = addr
        try:
            sock.settimeout(_CFG.conn_timeout)
            if banner_bytes:
                _send_safe(sock, banner_bytes)
            raw  = _recv_safe(sock, _CFG.recv_bytes, 8.0)
            data = raw.decode("utf-8", errors="ignore").strip()
            log_event(ip, port, proto,
                      f"Data: {data[:100]}" if data else "Empty connection",
                      {"raw_bytes": len(raw)})
        except socket.timeout:
            log_event(ip, port, proto, "Connection timed out")
        except Exception as e:
            log_event(ip, port, proto, f"Handler error: {e}")
        finally:
            sock.close()
    return handle_custom


# Protocol registry
PROTOCOL_HANDLERS: Dict[str, Callable] = {
    "SSH":    handle_ssh,
    "HTTP":   handle_http,
    "HTTPS":  handle_https,
    "FTP":    handle_ftp,
    "TELNET": handle_telnet,
    "SMTP":   handle_smtp,
    "MYSQL":  handle_mysql,
    "REDIS":  handle_redis,
    "RDP":    handle_rdp,
}

DEFAULT_PORTS: Dict[str, int] = {
    "SSH": 22, "HTTP": 80, "HTTPS": 443, "FTP": 21, "TELNET": 23,
    "SMTP": 25, "MYSQL": 3306, "REDIS": 6379, "RDP": 3389, "DNS": 53,
}
