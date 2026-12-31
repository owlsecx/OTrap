

from __future__ import annotations
from .htmlkit import html_bars, html_page, html_search, html_table, html_tiles
from .deps import Dict, List, Tuple, csv, defaultdict, json, os, time
from .banner import banner
from .config import save_config
from .constants import C, VERSION, _PROTO_COLOR, _THREAT_COLOR, color
from .helpers import _mini_bar, _prompt, _prompt_bool, _prompt_int, _threat_badge, _threat_level, clear, err, nfo, now_str, ok, print_header, row, section, ts_compact, warn
from .protocol_choice import _proto_choice
from .protocols import PROTOCOL_HANDLERS, handle_http, make_custom_handler
from .state import _ACTIVE_SERVERS, _CFG, _IP_COUNTS, _RATE_LIMITER, _STORAGE, _reinit_globals
from .storage_config import StorageConfig
from .storage_wizard import storage_wizard
from .tcp_server import HoneypotServer
from .udp_dns import DNSHoneypot

# ═══════════════════════════════════════════════════════════════
#  MODULE: START LISTENER
# ═══════════════════════════════════════════════════════════════

def module_start_listener():
    clear(); banner()
    print_header("Start Honeypot Listener")

    cfg        = _CFG
    proto, port = _proto_choice()

    if port in _ACTIVE_SERVERS:
        warn(f"Port {port} already has an active listener.")
        if not _prompt_bool("Replace it?"):
            return
        _ACTIVE_SERVERS[port].stop()
        del _ACTIVE_SERVERS[port]
        time.sleep(0.3)

    if proto == "DNS":
        server  = DNSHoneypot(ip=cfg.bind_ip, port=port)
        ok_flag, msg = server.start()
        if ok_flag:
            _ACTIVE_SERVERS[port] = server
            ok(f"DNS (UDP) honeypot active on {cfg.bind_ip}:{port}")
        else:
            err(f"Failed to start DNS listener: {msg}")
            if "Permission denied" in msg:
                nfo("Port 53 requires root / CAP_NET_BIND_SERVICE.")
        return

    if proto == "CUSTOM":
        rb     = _prompt("Banner to send on connect (blank=none)", "")
        banner_b = (rb + "\r\n").encode() if rb else b""
        handler  = make_custom_handler(banner_b, "CUSTOM")
    else:
        handler = PROTOCOL_HANDLERS[proto]

    server = HoneypotServer(
        ip=cfg.bind_ip, port=port,
        handler=handler, protocol=proto,
        max_workers=cfg.max_workers,
    )
    ok_flag, msg = server.start()
    if ok_flag:
        _ACTIVE_SERVERS[port] = server
        ok(f"{proto} honeypot active on {cfg.bind_ip}:{port}")
        nfo(f"Storage: {_STORAGE.log_path_info()}")
    else:
        err(f"Failed to start listener: {msg}")
        if "Permission denied" in msg:
            nfo("Ports <1024 require root or CAP_NET_BIND_SERVICE.")


# ═══════════════════════════════════════════════════════════════
#  MODULE: MULTI-LISTENER
# ═══════════════════════════════════════════════════════════════

def module_multi_listener():
    clear(); banner()
    print_header("Multi-Listener Setup")
    print()

    cfg = _CFG
    section("Configured Port Plan")
    for port, proto in cfg.multi_ports:
        status = (color("ACTIVE", C.GREEN)
                  if port in _ACTIVE_SERVERS else color("idle", C.DIM))
        pc     = _PROTO_COLOR.get(proto.upper(), C.WHITE)
        row(f"{color(proto, pc)}", f":{port}  [{status}]", width=14)

    print()
    if not _prompt_bool("Launch all listed ports?", True):
        return

    started = failed = 0
    for port, proto in cfg.multi_ports:
        if port in _ACTIVE_SERVERS:
            nfo(f"Port {port} already active — skipping.")
            continue
        if proto.upper() == "DNS":
            server   = DNSHoneypot(ip=cfg.bind_ip, port=port)
            ok_flag, msg = server.start()
        else:
            handler  = PROTOCOL_HANDLERS.get(proto.upper(), handle_http)
            server   = HoneypotServer(
                ip=cfg.bind_ip, port=port,
                handler=handler, protocol=proto.upper(),
                max_workers=cfg.max_workers,
            )
            ok_flag, msg = server.start()
        if ok_flag:
            _ACTIVE_SERVERS[port] = server
            pc = _PROTO_COLOR.get(proto.upper(), C.WHITE)
            ok(f"{color(proto.upper(), pc):20s}  :{port}")
            started += 1
        else:
            err(f"{proto.upper():8s}  :{port}  — {msg}")
            failed += 1
        time.sleep(0.05)

    print()
    nfo(f"Started: {color(str(started), C.GREEN)}   Failed: {color(str(failed), C.RED)}")
    if failed:
        warn("Ports <1024 may need root / sudo.")


# ═══════════════════════════════════════════════════════════════
#  MODULE: STOP LISTENER
# ═══════════════════════════════════════════════════════════════

def module_stop_listener():
    clear(); banner()
    print_header("Stop Listener")
    print()

    if not _ACTIVE_SERVERS:
        warn("No active listeners."); return

    section(f"Active Listeners ({len(_ACTIVE_SERVERS)})")
    ports = sorted(_ACTIVE_SERVERS.keys())
    for i, p in enumerate(ports, 1):
        srv = _ACTIVE_SERVERS[p]
        pc  = _PROTO_COLOR.get(srv.protocol, C.WHITE)
        print(f"  {color(str(i).rjust(2), C.CYAN)}  "
              f"{color(srv.protocol.ljust(8), pc)} "
              f":{p}  "
              f"{color(f'conns={srv.connections}', C.DIM)}  "
              f"{color(f'up={srv.uptime}', C.DIM)}")

    print()
    raw = _prompt("Port to stop (number) or 'all'", "all")
    if raw.lower() == "all":
        for srv in list(_ACTIVE_SERVERS.values()):
            srv.stop()
        _ACTIVE_SERVERS.clear()
        ok("All listeners stopped.")
    else:
        try:
            p = int(raw)
            if p in _ACTIVE_SERVERS:
                _ACTIVE_SERVERS[p].stop()
                del _ACTIVE_SERVERS[p]
                ok(f"Port {p} stopped.")
            else:
                err(f"No active listener on port {p}.")
        except ValueError:
            err("Invalid input.")


# ═══════════════════════════════════════════════════════════════
#  MODULE: VIEW LOG
# ═══════════════════════════════════════════════════════════════

def module_view_log():
    clear(); banner()
    print_header("Log Viewer")
    print()

    total = _STORAGE.count_events()
    nfo(f"Total events in storage: {color(str(total), C.CYAN)}")
    nfo(f"Backend: {_STORAGE.log_path_info()}")
    print()

    section("Filters")
    proto_filter = _prompt("Protocol filter (blank=all)", "").upper()
    ip_filter    = _prompt("IP filter (blank=all)", "")
    limit        = _prompt_int("Max events to display", 50, mn=1, mx=5000)
    show_creds   = _prompt_bool("Highlight credentials only?", False)

    events = _STORAGE.read_events(limit=limit,
                                  proto_filter=proto_filter,
                                  ip_filter=ip_filter)
    if show_creds:
        events = [e for e in events if e.get("username") or e.get("password")]

    if not events:
        print()
        warn("No matching events found.")
        return

    print_header(f"{len(events)} Events")
    for entry in events:
        proto = entry.get("protocol", "?")
        pc    = _PROTO_COLOR.get(proto, C.WHITE)
        tag   = color(f"[{proto:7s}]", pc)
        src   = color(f"{entry.get('src_ip','?')}:{entry.get('src_port','?')}", C.WHITE)
        msg   = color(entry.get("message", "")[:70], C.DIM + C.WHITE)
        ts    = color(entry.get("timestamp", "")[:19], C.DIM)
        threat = entry.get("threat", "")
        tc    = _THREAT_COLOR.get(threat, C.DIM)
        tb    = color(f"[{threat}]", tc) if threat else ""
        print(f"  {ts}  {tag}  {src}  {msg}  {tb}")
        for key in ("username", "password", "user_agent"):
            val = entry.get(key)
            if val:
                print("  " + color("│", C.YELLOW) +
                      "       " + color(f"{key}: ", C.DIM) +
                      color(str(val)[:80], C.YELLOW))


# ═══════════════════════════════════════════════════════════════
#  MODULE: LIVE MONITOR
# ═══════════════════════════════════════════════════════════════

def module_live_monitor():
    clear(); banner()
    print_header("Live Monitor")
    print()
    nfo("Real-time event feed — Ctrl+C to return to menu")
    print(color("─" * 78, C.CYAN))
    print()

    if not _ACTIVE_SERVERS:
        warn("No active listeners — start one first.")
        return

    cfg      = _CFG
    last_pos = 0
    # Try text log for live tailing
    text_path = cfg.storage.text_path
    if os.path.isfile(text_path):
        last_pos = os.path.getsize(text_path)

    try:
        while True:
            time.sleep(0.4)
            if not os.path.isfile(text_path):
                continue
            size = os.path.getsize(text_path)
            if size <= last_pos:
                continue
            with open(text_path, encoding="utf-8", errors="ignore") as f:
                f.seek(last_pos)
                new_data = f.read()
            last_pos = size
            for line in new_data.splitlines():
                line = line.strip()
                if not line: continue
                try:
                    e     = json.loads(line)
                    proto = e.get("protocol", "?")
                    pc    = _PROTO_COLOR.get(proto, C.WHITE)
                    tag   = color(f"[{proto:7s}]", pc)
                    src   = color(f"{e.get('src_ip','?')}:{e.get('src_port','?')}", C.WHITE)
                    msg   = color(e.get("message", "")[:65], C.DIM + C.WHITE)
                    ts    = color(e.get("timestamp", "")[:19], C.DIM)
                    threat = e.get("threat", "")
                    tc    = _THREAT_COLOR.get(threat, C.DIM)
                    tb    = color(f"[{threat}]", tc) if threat else ""
                    print(f"  {ts}  {tag}  {src}  {msg}  {tb}")
                    if e.get("username"):
                        print("  " + color("│", C.YELLOW) +
                              "       " + color("user: ", C.DIM) +
                              color(str(e["username"])[:50], C.YELLOW))
                except Exception:
                    pass
    except KeyboardInterrupt:
        print()
        nfo("Live monitor stopped.")


# ═══════════════════════════════════════════════════════════════
#  MODULE: STATISTICS
# ═══════════════════════════════════════════════════════════════

def module_statistics():
    clear(); banner()
    print_header("Statistics & Threat Map")
    print()

    events = _STORAGE.read_events(limit=50000)
    if not events:
        warn("No events recorded yet."); return

    total        = len(events)
    ip_counts:     Dict[str, int]  = defaultdict(int)
    proto_counts:  Dict[str, int]  = defaultdict(int)
    hour_counts:   Dict[int, int]  = defaultdict(int)
    threat_counts: Dict[str, int]  = defaultdict(int)
    cred_attempts: int = 0
    passwords:     Dict[str, int]  = defaultdict(int)

    for e in events:
        ip_counts[e.get("src_ip", "?")] += 1
        proto_counts[e.get("protocol", "?")] += 1
        threat_counts[e.get("threat", "?")] += 1
        ts = e.get("timestamp", "")
        if ts:
            try: hour_counts[int(ts[11:13])] += 1
            except Exception: pass
        if e.get("username") or e.get("password"):
            cred_attempts += 1
        pw = e.get("password", "")
        if pw: passwords[str(pw)] += 1

    blocked = len(_RATE_LIMITER.get_blocked())

    # ── Overview ──────────────────────────────────────────────
    section("Overview")
    row("Total events",       total,                val_color=C.WHITE)
    row("Unique IPs",         len(ip_counts),        val_color=C.CYAN)
    row("Credential attempts",cred_attempts,         val_color=C.ORANGE)
    row("Blocked IPs",        blocked,               val_color=C.RED)
    row("Active listeners",   len(_ACTIVE_SERVERS),  val_color=C.GREEN)

    # ── Threat Distribution ───────────────────────────────────
    section("Threat Level Distribution")
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        cnt = threat_counts.get(level, 0)
        pct = cnt / max(total, 1) * 100
        bar = _mini_bar(cnt, total, 25, _THREAT_COLOR.get(level, C.WHITE))
        print("  " + color("│", C.YELLOW) + "  " +
              color(level.ljust(10), _THREAT_COLOR.get(level, C.WHITE)) +
              color(f"{cnt:6d}  {pct:5.1f}%  ", C.DIM) + bar)

    # ── Top 15 Source IPs ─────────────────────────────────────
    section("Top 15 Source IPs (Threat Map)")
    top_ips   = sorted(ip_counts.items(), key=lambda x: -x[1])[:15]
    max_ip_cnt = top_ips[0][1] if top_ips else 1
    for ip, cnt in top_ips:
        level = _threat_level(cnt)
        tc    = _THREAT_COLOR.get(level, C.WHITE)
        bar   = _mini_bar(cnt, max_ip_cnt, 20, tc)
        blocked_badge = color(" [BLOCKED]", C.RED) if _RATE_LIMITER.is_blocked(ip) else ""
        print("  " + color("│", C.YELLOW) + "  " +
              color(ip.ljust(18), C.WHITE) +
              color(f"{cnt:5d}  ", C.DIM) + bar + "  " +
              _threat_badge(level) + blocked_badge)

    # ── Protocol Breakdown ────────────────────────────────────
    section("Protocol Breakdown")
    max_p = max(proto_counts.values()) if proto_counts else 1
    for proto, cnt in sorted(proto_counts.items(), key=lambda x: -x[1]):
        pc  = _PROTO_COLOR.get(proto, C.WHITE)
        pct = cnt / max(total, 1) * 100
        bar = _mini_bar(cnt, max_p, 20, pc)
        print("  " + color("│", C.YELLOW) + "  " +
              color(proto.ljust(10), pc) +
              color(f"{cnt:5d}  {pct:5.1f}%  ", C.DIM) + bar)

    # ── Hourly Activity ───────────────────────────────────────
    section("Activity by Hour (local time)")
    max_h = max(hour_counts.values()) if hour_counts else 1
    for h in range(24):
        cnt = hour_counts.get(h, 0)
        bar = _mini_bar(cnt, max_h, 30, C.CYAN)
        mark = color("◀ peak", C.YELLOW) if cnt == max_h and cnt > 0 else ""
        print("  " + color("│", C.YELLOW) + "  " +
              color(f"{h:02d}:00  ", C.DIM) +
              color(f"{cnt:4d}  ", C.WHITE) + bar + "  " + mark)

    # ── Top Passwords ─────────────────────────────────────────
    if passwords:
        section("Top 10 Tried Passwords")
        max_pw = max(passwords.values())
        for pw, cnt in sorted(passwords.items(), key=lambda x: -x[1])[:10]:
            bar = _mini_bar(cnt, max_pw, 20, C.ORANGE)
            print("  " + color("│", C.YELLOW) + "  " +
                  color(str(pw)[:22].ljust(24), C.YELLOW) +
                  color(f"{cnt:4d}  ", C.DIM) + bar)

    # ── Active Servers ────────────────────────────────────────
    section("Active Listeners")
    if _ACTIVE_SERVERS:
        for p, srv in sorted(_ACTIVE_SERVERS.items()):
            pc = _PROTO_COLOR.get(srv.protocol, C.WHITE)
            row(f"{color(srv.protocol, pc)}:{p}",
                f"conns={srv.connections}  up={srv.uptime}")
    else:
        nfo("No active listeners.")


# ═══════════════════════════════════════════════════════════════
#  MODULE: EXPORT
# ═══════════════════════════════════════════════════════════════

def events_page(events: List[dict], proto_filter: str = "", ip_filter: str = "") -> str:
    """HTML report of the events. Everything in them comes from strangers
    and is escaped by the table."""
    count = lambda key: sorted(
        ((k, sum(e.get(key) == k for e in events)) for k in {e.get(key) for e in events} if k),
        key=lambda x: -x[1])[:10]
    sources = count("src_ip")
    body = html_tiles([("Events", len(events), ""), ("Sources", len({e.get("src_ip") for e in events}), "addresses"),
                       ("With login data", sum(bool(e.get("username") or e.get("password")) for e in events), "")])
    body += html_bars("Protocols", count("protocol")) + html_bars("Most active sources", sources)
    body += "<h2>Events</h2>\n" + html_search("Filter events") + html_table(
        ("Time", "Protocol", "Source", "Port", "Message", "User", "Password", "Agent", "Threat"),
        [tuple("" if e.get(k) is None else e.get(k) for k in
               ("timestamp", "protocol", "src_ip", "src_port", "message", "username", "password", "user_agent", "threat"))
         for e in events], find=True)
    meta = [("Generated", now_str())] + [(n, v) for n, v in (("Protocol", proto_filter), ("Source", ip_filter)) if v]
    return html_page("OTrap", VERSION, "khaled.s.haddad · owlsec.org", "Honeypot Report", meta, body)


def module_export():
    clear(); banner()
    print_header("Export Events")
    print()

    total = _STORAGE.count_events()
    if total == 0:
        warn("No events to export."); return
    nfo(f"Events available: {color(str(total), C.CYAN)}")
    nfo(f"Source: {_STORAGE.log_path_info()}")
    print()

    # ── Format ────────────────────────────────────────────────
    section("Export Format")
    fmts = [
        ("1", C.CYAN,   "JSON         ", "Pretty-printed array — human-readable"),
        ("2", C.YELLOW, "CSV          ", "Spreadsheet compatible"),
        ("3", C.GREEN,  "JSONL        ", "Line-delimited JSON — streamable"),
        ("4", C.WHITE,  "Plain Text   ", "Readable event report"),
        ("5", C.MAGENTA, "HTML         ", "Report page with search and sorting"),
    ]
    for key, clr, name, desc in fmts:
        print("  " + color(f"[{key}]", clr) + "  " +
              color(name, C.WHITE) + color("─ " + desc, C.DIM))
    fmt = _prompt("Select format [1/2/3/4/5]", "1")

    # ── Filters ───────────────────────────────────────────────
    section("Filters  (optional)")
    proto_filter = _prompt("Protocol filter (blank=all)", "").upper()
    ip_filter    = _prompt("IP filter (blank=all)", "")
    limit        = _prompt_int("Max events to export", total, mn=1, mx=500000)

    events = _STORAGE.read_events(limit=limit,
                                  proto_filter=proto_filter,
                                  ip_filter=ip_filter)
    if not events:
        warn("No matching events."); return
    nfo(f"Matched {len(events)} events.")

    # ── Output Path ───────────────────────────────────────────
    section("Output Path")
    ext_map = {"1": ".json", "2": ".csv", "3": ".jsonl", "4": ".txt", "5": ".html"}
    ext     = ext_map.get(fmt, ".json")
    default_out = os.path.join(os.getcwd(), f"otrap_export_{ts_compact()}{ext}")
    out_path = _prompt("Output file path", default_out)

    out_dir = os.path.dirname(os.path.abspath(out_path))
    from .storage import _safe_event
    events = [_safe_event(event) for event in events]
    os.makedirs(out_dir, exist_ok=True)

    # ── Write ─────────────────────────────────────────────────
    try:
        if fmt == "1":
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(events, f, indent=2, ensure_ascii=False, default=str)

        elif fmt == "2":
            fields = ["timestamp","protocol","src_ip","src_port",
                      "message","username","password","user_agent",
                      "raw_bytes","threat"]
            with open(out_path, "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
                w.writeheader()
                for e in events: w.writerow(e)

        elif fmt == "3":
            with open(out_path, "w", encoding="utf-8") as f:
                for e in events:
                    f.write(json.dumps(e, ensure_ascii=False, default=str) + "\n")

        elif fmt == "5":
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(events_page(events, proto_filter, ip_filter))

        else:  # plain text
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(f"{'='*70}\n")
                f.write(f"  OTrap Event Report  ·  {now_str()}  ·  {VERSION}\n")
                f.write(f"  Total: {len(events)} events\n")
                if proto_filter: f.write(f"  Protocol filter: {proto_filter}\n")
                if ip_filter:    f.write(f"  IP filter: {ip_filter}\n")
                f.write(f"{'='*70}\n\n")
                for e in events:
                    f.write(
                        f"[{e.get('timestamp','')}] "
                        f"{e.get('protocol',''):8s} "
                        f"{e.get('src_ip','')}:{e.get('src_port','')}  "
                        f"{e.get('message','')}\n"
                    )
                    for k in ("username","password","user_agent"):
                        if e.get(k): f.write(f"  {k}: {e[k]}\n")
                    f.write("\n")

        ok(f"Exported {len(events)} events → {out_path}")
    except Exception as e:
        err(f"Export failed: {e}")


# ═══════════════════════════════════════════════════════════════
#  MODULE: BLOCKLIST
# ═══════════════════════════════════════════════════════════════

def module_blocklist():
    clear(); banner()
    print_header("IP Blocklist Manager")
    print()

    blocked = _RATE_LIMITER.get_blocked()
    section(f"Blocked IPs  ({len(blocked)} total)")
    if not blocked:
        nfo("Blocklist is empty — no IPs currently blocked.")
    else:
        for i, ip in enumerate(blocked, 1):
            cnt = _IP_COUNTS.get(ip, 0)
            level = _threat_level(cnt)
            print(f"  {color(str(i).rjust(3), C.DIM)}  "
                  f"{color(ip.ljust(20), C.RED)}  "
                  f"{color(f'{cnt:4d} events', C.DIM)}  "
                  f"{_threat_badge(level)}")

    print()
    print("  " + color("[A]", C.RED)    + "  Add IP to blocklist")
    print("  " + color("[R]", C.GREEN)  + "  Remove IP from blocklist")
    print("  " + color("[C]", C.ORANGE) + "  Clear entire blocklist")
    print("  " + color("[X]", C.DIM)    + "  Back")
    print()

    choice = _prompt("Action", "X").upper()
    if choice == "A":
        ip = _prompt("IP address to block", "")
        if ip:
            _RATE_LIMITER.block(ip)
            ok(f"Blocked: {ip}")
    elif choice == "R":
        ip = _prompt("IP address to unblock", "")
        if ip:
            _RATE_LIMITER.unblock(ip)
            ok(f"Unblocked: {ip}")
    elif choice == "C":
        if _prompt_bool("Clear ALL blocked IPs?"):
            _RATE_LIMITER.clear_blocked()
            ok("Blocklist cleared.")


# ═══════════════════════════════════════════════════════════════
#  MODULE: SETTINGS
# ═══════════════════════════════════════════════════════════════

def module_settings():
    clear(); banner()
    print_header("Settings")
    print()

    cfg = _CFG
    sc  = cfg.storage

    section("Network")
    row("Bind IP",          cfg.bind_ip)
    row("Max workers",      cfg.max_workers)
    row("Conn timeout",     f"{cfg.conn_timeout}s")
    row("Recv buffer",      f"{cfg.recv_bytes}B")

    section("Rate Limiting & Threat")
    row("Rate limit /min",  cfg.rate_limit_per_min)
    row("Auto-block at",    f"{cfg.auto_block_threshold} events")

    section("Storage")
    row("Backend",          sc.backend.upper(), vc=C.CYAN)
    if sc.backend in (StorageConfig.TEXT, StorageConfig.BOTH):
        row("Text log",     sc.text_path)
    if sc.backend in (StorageConfig.SQLITE, StorageConfig.BOTH):
        row("SQLite DB",    sc.db_path)
    row("Rotate at",        f"{sc.rotate_mb} MB")

    section("Multi-Listener Ports")
    for p, proto in cfg.multi_ports:
        pc = _PROTO_COLOR.get(proto.upper(), C.WHITE)
        row(color(proto, pc), f":{p}", width=14)

    print()
    print("  " + color("[E]", C.CYAN)    + "  Edit network / rate / threshold settings")
    print("  " + color("[S]", C.YELLOW)  + "  Storage wizard (change backend / paths)")
    print("  " + color("[P]", C.GREEN)   + "  Edit multi-listener ports")
    print("  " + color("[X]", C.DIM)     + "  Back")
    print()

    choice = _prompt("Option", "X").upper()

    if choice == "E":
        section("Network Settings")
        cfg.bind_ip      = _prompt("Bind IP",              cfg.bind_ip)
        cfg.max_workers  = _prompt_int("Max workers",      cfg.max_workers, mn=1, mx=500)
        cfg.conn_timeout = _prompt_int("Conn timeout (s)", cfg.conn_timeout, mn=1, mx=300)
        cfg.recv_bytes   = _prompt_int("Recv buffer (B)",  cfg.recv_bytes,  mn=256, mx=65536)
        section("Rate Limiting")
        cfg.rate_limit_per_min   = _prompt_int("Max events per IP per minute",
                                               cfg.rate_limit_per_min, mn=1, mx=10000)
        cfg.auto_block_threshold = _prompt_int("Auto-block after N events (CRITICAL)",
                                               cfg.auto_block_threshold, mn=5, mx=10000)
        save_config(cfg)
        _RATE_LIMITER.max_per_min   = cfg.rate_limit_per_min
        _RATE_LIMITER.auto_block_at = cfg.auto_block_threshold
        ok("Settings saved.")

    elif choice == "S":
        new_sc = storage_wizard(current=cfg.storage)
        cfg.storage = new_sc
        save_config(cfg)
        _reinit_globals()
        ok("Storage reconfigured.")

    elif choice == "P":
        section("Multi-Listener Ports")
        nfo("Enter port:protocol pairs separated by spaces")
        nfo("e.g. 22:SSH 80:HTTP 21:FTP 23:TELNET 25:SMTP 3306:MYSQL")
        default = " ".join(f"{p}:{proto}" for p, proto in cfg.multi_ports)
        raw     = _prompt("Ports", default)
        new_mp: List[Tuple[int, str]] = []
        for tok in raw.split():
            try:
                pp, pr = tok.split(":", 1)
                new_mp.append((int(pp), pr.upper()))
            except Exception:
                pass
        if new_mp:
            cfg.multi_ports = new_mp
            save_config(cfg)
            ok(f"Updated {len(new_mp)} port(s).")
        else:
            warn("No valid ports entered — unchanged.")
