#!/usr/bin/env python3
"""
CONNECT fuzzer / scanner (HTTP/1.1) with smart heuristics.

Features
- HTTP/1.1 CONNECT via a proxy (plain TCP). Optional Basic auth.
- Parallel scanning with jitter and per-port timeouts.
- Protocol probes:
  * HTTP: HEAD /
  * TLS: minimal ClientHello with optional SNI and ALPN (does not complete TLS)
  * Generic banner read
  * Heuristics for no-banner sockets:
      - idle-open (write ping, read nothing within idle window)
      - closed-on-write (single byte triggers immediate close)
- Nicely formatted human output OR JSONL.
- Optional duplex smoke test (send+read small bytes post CONNECT).
- “Prefer TLS first” ordering on common TLS ports; otherwise dynamically pivot.
- Sensible defaults; lots of knobs for research use.

Notes
- This is HTTP/1.1 CONNECT. For H2 CONNECT, use a real H2 forward proxy (not the H2 WS lab listener).
- No external deps; standard library only.

Example quick start
  python3 clients/connect_scanner.py --proxy-host 127.0.0.1 --proxy-port 8888 \
    --target-host example.com --ports 80,443 --sni example.com --alpn http/1.1
"""

import argparse
import base64
import binascii
import concurrent.futures
import os
import random
import socket
import struct
import sys
import time
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

# ------------------------
# Utility / CLI parsing
# ------------------------

DEFAULT_TLS_PORTS = {443, 8443, 9443, 9444, 993, 995, 465, 587, 990, 5061, 8448, 5671, 33060}


def parse_ports(spec: Optional[str]) -> List[int]:
    """
    Return a sorted, de-duplicated list of port numbers from a string like:
    "22,80,443,8080-8083". Invalid or empty pieces are ignored.
    """
    if not spec:
        return []
    out: List[int] = []
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            a_str, b_str = chunk.split("-", 1)
            a = int(a_str)
            b = int(b_str)
            if a > b:
                a, b = b, a
            out.extend(range(a, b + 1))
        else:
            out.append(int(chunk))
    return sorted(set(out))


def load_targets_from_jsonl(path: str) -> List[Tuple[str, List[int]]]:
    """Read lines like: {"host":"10.0.0.5","ports":[22,80]}"""
    out: List[Tuple[str, List[int]]] = []
    import json

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                host = obj["host"]
                ports = [int(p) for p in obj["ports"]]
                out.append((host, ports))
            except Exception:
                continue
    return out


def hexdump_prefix(b: bytes, n: int = 32) -> str:
    return binascii.hexlify(b[:n]).decode()


def to_ascii_snippet(b: bytes, n: int = 64) -> str:
    s = []
    for ch in b[:n]:
        if 32 <= ch < 127:
            s.append(chr(ch))
        elif ch in (9, 10, 13):
            s.append({9: "\\t", 10: "\\n", 13: "\\r"}[ch])
        else:
            s.append(".")
    return "".join(s)


# ------------------------
# Color
# ------------------------


class Color:
    def __init__(self, enabled: bool):
        self.enabled = enabled
        self.G = "\033[32m" if enabled else ""
        self.Y = "\033[33m" if enabled else ""
        self.R = "\033[31m" if enabled else ""
        self.C = "\033[36m" if enabled else ""
        self.B = "\033[34m" if enabled else ""
        self.M = "\033[35m" if enabled else ""
        self.N = "\033[0m" if enabled else ""


# ------------------------
# Proxy CONNECT
# ------------------------


def connect_tunnel(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    timeout: float,
    proxy_username: Optional[str] = None,
    proxy_password: Optional[str] = None,
) -> Tuple[Optional[socket.socket], Optional[int], bytes]:
    """
    Build a CONNECT tunnel to target via proxy. Returns (socket or None, code, raw_resp).
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((proxy_host, proxy_port))
        # Form CONNECT request
        lines = [
            f"CONNECT {target_host}:{target_port} HTTP/1.1",
            f"Host: {target_host}:{target_port}",
        ]
        if proxy_username is not None and proxy_password is not None:
            token = f"{proxy_username}:{proxy_password}".encode()
            auth = base64.b64encode(token).decode()
            lines.append(f"Proxy-Authorization: Basic {auth}")
        lines.append("\r\n")
        req = ("\r\n".join(lines)).encode("ascii")
        s.sendall(req)

        # Read HTTP response headers
        raw = b""
        start = time.perf_counter()
        while (time.perf_counter() - start) < timeout and b"\r\n\r\n" not in raw:
            chunk = s.recv(4096)
            if not chunk:
                break
            raw += chunk

        # Parse status
        code = None
        first = raw.split(b"\r\n", 1)[0]
        if first.startswith(b"HTTP/1."):
            parts = first.split()
            if len(parts) >= 2 and parts[1].isdigit():
                code = int(parts[1])

        if code == 200:
            return s, code, raw
        else:
            try:
                s.close()
            except Exception:
                pass
            return None, code, raw
    except Exception:
        try:
            s.close()
        except Exception:
            pass
        return None, None, b""


# ------------------------
# Probes
# ------------------------


def probe_http_head(s: socket.socket, host: str, timeout: float) -> Tuple[bool, bytes, str]:
    """
    Send a minimal HTTP HEAD to classify HTTP-ish services.
    """
    try:
        s.settimeout(timeout)
        req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
        s.sendall(req)
        data = b""
        start = time.perf_counter()
        while (time.perf_counter() - start) < timeout and len(data) < 4096:
            try:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
                if b"\r\n" in data:
                    break
            except socket.timeout:
                break
        if data.startswith(b"HTTP/1."):
            return True, data, "http-head"
        # Some servers respond HTTP/1.0 or other, still classify as HTTP
        if data[:4] == b"HTTP":
            return True, data, "http-head"
        return False, data, "no-http"
    except Exception:
        return False, b"", "error"


def build_tls_client_hello(server_name: Optional[str], alpn: Optional[str]) -> bytes:
    """
    Minimal TLS 1.2 ClientHello with optional SNI and ALPN.
    This is *not* a full modern CH; it's just to elicit a TLS alert/handshake.
    """
    rnd = os.urandom(32)
    session_id = b""
    # A small cipher suite list (ancient + one modern-ish) to trigger responses.
    # 0x1301 = TLS_AES_128_GCM_SHA256 (TLS 1.3) – included for breadth (servers may still alert)
    # 0xC02F = TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    # 0x002F = TLS_RSA_WITH_AES_128_CBC_SHA
    cipher_suites = [0x1301, 0xC02F, 0x002F]
    cs_bytes = b"".join(struct.pack("!H", cs) for cs in cipher_suites)
    comp_methods = b"\x00"  # null

    extensions = b""

    # SNI
    if server_name:
        host_bytes = server_name.encode("idna")
        sni_list = b"\x00" + struct.pack("!H", len(host_bytes)) + host_bytes
        sni_ext_body = struct.pack("!H", len(sni_list)) + sni_list
        extensions += struct.pack("!HH", 0x0000, len(sni_ext_body)) + sni_ext_body

    # ALPN
    if alpn:
        proto = alpn.encode("ascii")
        alpn_list = struct.pack("!B", len(proto)) + proto
        alpn_body = struct.pack("!H", len(alpn_list)) + alpn_list
        extensions += struct.pack("!HH", 0x0010, len(alpn_body)) + alpn_body

    # Extensions length
    ch_body = b""
    ch_body += b"\x03\x03"  # TLS version 1.2
    ch_body += rnd  # Random
    ch_body += struct.pack("!B", len(session_id)) + session_id
    ch_body += struct.pack("!H", len(cs_bytes)) + cs_bytes
    ch_body += struct.pack("!B", len(comp_methods)) + comp_methods
    ch_body += struct.pack("!H", len(extensions)) + extensions

    # Handshake wrapper
    hs = b"\x01" + struct.pack("!I", len(ch_body))[1:] + ch_body
    # TLS record
    rec = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
    return rec


def probe_tls_peek(
    s: socket.socket,
    timeout: float,
    sni: Optional[str],
    alpn: Optional[str],
) -> Tuple[bool, bytes, str]:
    """
    Write a minimal ClientHello and read a small response.
    We classify anything that looks like a TLS Alert/Handshake as TLS.
    """
    try:
        s.settimeout(timeout)
        ch = build_tls_client_hello(sni, alpn)
        s.sendall(ch)
        data = b""
        start = time.perf_counter()
        while (time.perf_counter() - start) < timeout and len(data) < 64:
            try:
                chunk = s.recv(64)
                if not chunk:
                    break
                data += chunk
                if len(data) >= 7:  # enough for content-type and version & length
                    break
            except socket.timeout:
                break

        # TLS Alert record starts with 0x15 0x03 0x0x 0x00 0x02 ...
        if len(data) >= 5 and data[0] == 0x15 and data[1] == 0x03:
            return True, data, "tls-alert"
        # Handshake record 0x16
        if len(data) >= 5 and data[0] == 0x16 and data[1] == 0x03:
            return True, data, "tls-handshake"
        # Some servers send garbage or nothing; treat as inconclusive
        if data:
            # Might still be TLS (encrypted alert after version negotiation), call it TLS-ish
            return True, data, "tls-unknown"
        return False, data, "no-tls"
    except Exception:
        return False, b"", "error"


def read_banner(s: socket.socket, timeout: float, max_bytes: int = 128) -> bytes:
    try:
        s.settimeout(timeout)
        data = b""
        start = time.perf_counter()
        while (time.perf_counter() - start) < timeout and len(data) < max_bytes:
            try:
                chunk = s.recv(max_bytes - len(data))
                if not chunk:
                    break
                data += chunk
                if data:
                    break
            except socket.timeout:
                break
        return data
    except Exception:
        return b""


def idle_open_heuristic(
    s: socket.socket, read_timeout: float, idle_window_ms: int, ping: bytes
) -> str:
    """
    Write a tiny ping and expect *no* data and *no* close for a short window => likely open TCP.
    """
    try:
        s.settimeout(read_timeout)
        try:
            if ping:
                s.sendall(ping)
        except Exception:
            return "error"

        end = time.perf_counter() + (idle_window_ms / 1000.0)
        while time.perf_counter() < end:
            try:
                b = s.recv(1)
                if b == b"":  # closed
                    return "closed"
                if b:
                    return "data"
            except socket.timeout:
                # expected: nothing arrives
                pass
        return "idle"  # stayed open, no data => idle-open
    except Exception:
        return "error"


def closed_on_write_heuristic(s: socket.socket, read_timeout: float) -> bool:
    """
    Send a single byte and observe immediate close (typical of TCP RESET on write).
    """
    try:
        s.settimeout(read_timeout)
        try:
            s.sendall(b"X")
        except Exception:
            # send itself failed -> consider "closed"
            return True
        time.sleep(0.05)
        try:
            r = s.recv(1)
            return r == b""
        except socket.timeout:
            return False
    except Exception:
        return False


def duplex_smoke_test(s: socket.socket, read_timeout: float) -> bool:
    """
    Very small bi-directional sanity: write something and attempt to read *anything* back.
    Not all services echo; the test is weak and best-effort only.
    """
    try:
        s.settimeout(read_timeout)
        s.sendall(b"PING")
        try:
            r = s.recv(1)
            # either echoed data or some byte -> consider duplex working
            return bool(r)
        except socket.timeout:
            # No data; treat as inconclusive but not failure
            return False
    except Exception:
        return False


# ------------------------
# Scanner core
# ------------------------


def scan_one(
    args: argparse.Namespace,
    col: Color,
    services_counter: Dict[str, int],
    host: str,
    port: int,
) -> Tuple[str, Dict[str, object]]:
    """
    Returns a tuple of (human_line, json_dict)
    """
    # jitter
    if args.jitter_ms > 0:
        time.sleep(random.uniform(0, args.jitter_ms / 1000.0))

    t0 = time.perf_counter()
    s, code, raw = connect_tunnel(
        args.proxy_host,
        args.proxy_port,
        host,
        port,
        args.connect_timeout,
        proxy_username=args.proxy_username,
        proxy_password=args.proxy_password,
    )
    ttfb_ms = int((time.perf_counter() - t0) * 1000)

    if not s:
        # Denied or error
        if code is None:
            line = f"ERROR {host}:{port:<5}          ttfb={ttfb_ms}ms  err=no-tunnel"
            jd = {
                "host": host,
                "port": port,
                "cstat": "ERROR",
                "code": None,
                "ttfb_ms": ttfb_ms,
                "service": None,
                "why": "no-tunnel",
                "snippet_ascii": "",
                "snippet_hex": "",
            }
            return line, jd
        else:
            line = f"DENY  {host}:{port:<5}        code={code}  ttfb={ttfb_ms}ms"
            jd = {
                "host": host,
                "port": port,
                "cstat": "DENY",
                "code": code,
                "ttfb_ms": ttfb_ms,
                "service": None,
                "why": "proxy-deny",
                "snippet_ascii": "",
                "snippet_hex": "",
            }
            return line, jd

    # Inside tunnel from here
    # Choose probe order
    prefer_tls = args.prefer_tls_first or (port in args.tls_ports)

    service = None
    why = None
    detail = None
    snippet = b""

    def classify_http(data: bytes) -> str:
        top = data.split(b"\r\n", 1)[0]
        try:
            sline = top.decode("latin1", "ignore")
        except Exception:
            sline = "HTTP"
        return sline

    # Attempt probes based on order, then pivot
    # We reopen the tunnel for each pivot because probes can poison the socket.
    def reopen_tunnel() -> Optional[socket.socket]:
        s2, code2, _ = connect_tunnel(
            args.proxy_host,
            args.proxy_port,
            host,
            port,
            args.connect_timeout,
            proxy_username=args.proxy_username,
            proxy_password=args.proxy_password,
        )
        return s2 if (s2 and code2 == 200) else None

    try:
        # 1) First probe (TLS or HTTP)
        if prefer_tls:
            ok, data, tls_why = probe_tls_peek(s, args.read_timeout, args.sni, args.alpn)
            if ok:
                service = "https"
                why = f"tls-{tls_why} on https port"
                detail = (
                    "tls=alert"
                    if tls_why == "tls-alert"
                    else ("tls=handshake" if tls_why == "tls-handshake" else "tls")
                )
                snippet = data
            else:
                # pivot: try HTTP
                s.close()
                s = reopen_tunnel()
                if s:
                    ok, data, http_why = probe_http_head(s, host, args.read_timeout)
                    if ok:
                        service = "http"
                        why = http_why
                        detail = f"http={classify_http(data)}"
                        snippet = data
        else:
            ok, data, http_why = probe_http_head(s, host, args.read_timeout)
            if ok:
                service = "http"
                why = http_why
                detail = f"http={classify_http(data)}"
                snippet = data
            else:
                # pivot: try TLS
                s.close()
                s = reopen_tunnel()
                if s:
                    ok, data, tls_why = probe_tls_peek(s, args.read_timeout, args.sni, args.alpn)
                    if ok:
                        service = "https"
                        why = f"tls-{tls_why}"
                        detail = (
                            "tls=alert"
                            if tls_why == "tls-alert"
                            else ("tls=handshake" if tls_why == "tls-handshake" else "tls")
                        )
                        snippet = data

        # 2) If not classified yet, try banner
        if service is None and s:
            s.close()
            s = reopen_tunnel()
            if s:
                data = read_banner(s, args.read_timeout, 128)
                if data.startswith(b"SSH-"):
                    service = "ssh"
                    why = "banner"
                    detail = "ssh-greeting"
                    snippet = data
                elif data.startswith(b"220 ") or b"SMTP" in data[:40].upper():
                    service = "smtp"
                    why = "banner"
                    detail = "smtp-220"
                    snippet = data
                elif data:
                    service = "banner"
                    why = "banner"
                    detail = "binary" if any(ch < 9 or ch > 126 for ch in data[:16]) else "text"
                    snippet = data

        # 3) Idle/closed heuristics
        if service is None and s:
            s.close()
            s = reopen_tunnel()
            if s:
                # closed-on-write?
                if closed_on_write_heuristic(s, args.read_timeout):
                    service = "tcp-open"
                    why = "no-banner"
                    detail = "closed-on-write"
                else:
                    # idle-open?
                    result = idle_open_heuristic(
                        s, args.read_timeout, args.idle_window_ms, args.idle_ping
                    )
                    if result == "idle":
                        service = "tcp-open"
                        why = "no-banner"
                        detail = "idle-open"
                    elif result == "data":
                        # got some data but not classifiable
                        service = "banner"
                        why = "banner"
                        detail = "data"
                    else:
                        # "closed" or "error" => nothing to do; treat as inconclusive
                        pass

        # Optional duplex smoke
        duplex = None
        if args.duplex_smoke and s:
            try:
                s.close()
            except Exception:
                pass
            s = reopen_tunnel()
            if s:
                ok = duplex_smoke_test(s, args.read_timeout)
                duplex = "OK" if ok else "ERR"

    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass

    # Build output
    if service:
        services_counter[service] += 1
        # One-line human summary
        ttfb_ms = int((time.perf_counter() - t0) * 1000)
        if service == "http":
            line = (
                f"OPEN  {host}:{port:<5}        service=http     ttfb={ttfb_ms}ms  "
                f"{detail}  why={why}"
            )
        elif service == "https":
            extra = []
            if args.sni:
                extra.append(f"sni={args.sni}")
            if args.alpn:
                extra.append(f"alpn={args.alpn}")
            extra_s = ("  " + "  ".join(extra)) if extra else ""
            line = (
                f"OPEN  {host}:{port:<5}        service=https    ttfb={ttfb_ms}ms  "
                f"{detail}{extra_s}  why={why}"
            )
        elif service == "ssh":
            line = (
                f"OPEN  {host}:{port:<5}        service=ssh      ttfb={ttfb_ms}ms  "
                f"banner={to_ascii_snippet(snippet)}  why=banner"
            )
        elif service == "smtp":
            line = (
                f"OPEN  {host}:{port:<5}        service=smtp     ttfb={ttfb_ms}ms  "
                f"banner={to_ascii_snippet(snippet)}  why=banner"
            )
        elif service == "banner":
            line = (
                f"OPEN  {host}:{port:<5}        service=banner   ttfb={ttfb_ms}ms  "
                f"{detail}  snippet='{to_ascii_snippet(snippet)}'"
            )
        else:
            # tcp-open heuristics
            line = (
                f"OPEN  {host}:{port:<5}        service=tcp-open ttfb={ttfb_ms}ms  "
                f"heuristic={detail}  why={why}"
            )

        if args.duplex_smoke:
            line += f"  DUPLEX={duplex or 'ERR'}"

        # JSON dict
        jd = {
            "host": host,
            "port": port,
            "cstat": "OPEN",
            "code": 200,
            "ttfb_ms": ttfb_ms,
            "service": service,
            "why": why,
            "detail": detail,
            "snippet_ascii": to_ascii_snippet(snippet),
            "snippet_hex": hexdump_prefix(snippet),
        }
        return line, jd
    else:
        # We tunneled but did not classify => NO-BANNER (still open)
        services_counter["no-banner"] += 1
        ttfb_ms = int((time.perf_counter() - t0) * 1000)
        line = f"OPEN  {host}:{port:<5}        service=tcp-open ttfb={ttfb_ms}ms  why=no-banner"
        jd = {
            "host": host,
            "port": port,
            "cstat": "OPEN",
            "code": 200,
            "ttfb_ms": ttfb_ms,
            "service": "tcp-open",
            "why": "no-banner",
            "detail": None,
            "snippet_ascii": "",
            "snippet_hex": "",
        }
        return line, jd


# ------------------------
# Main
# ------------------------


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy-host", required=True)
    ap.add_argument("--proxy-port", type=int, required=True)
    ap.add_argument("--proxy-username")
    ap.add_argument("--proxy-password")

    ap.add_argument("--target-host")
    ap.add_argument("--ports", help="e.g., 22,80,443,8000-8100")
    ap.add_argument("--targets-json", help='JSONL lines: {"host":"h","ports":[80,443]}')

    ap.add_argument("--connect-timeout", type=float, default=2.5)
    ap.add_argument("--read-timeout", type=float, default=0.25)
    ap.add_argument("--concurrency", type=int, default=200)
    ap.add_argument("--jitter-ms", type=int, default=5)

    ap.add_argument("--sni", help="SNI for TLS probe")
    ap.add_argument("--no-sni", action="store_true", help="Disable SNI even if --sni is set")
    ap.add_argument("--alpn", help="ALPN token (e.g., http/1.1, h2)")

    ap.add_argument("--prefer-tls-first", action=argparse.BooleanOptionalAction, default=True)
    ap.add_argument(
        "--tls-ports",
        default=",".join(str(p) for p in sorted(DEFAULT_TLS_PORTS)),
        help="Ports treated as TLS-likely for initial probe ordering",
    )

    ap.add_argument(
        "--infer-idle-open",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Enable idle-open / closed-on-write heuristics",
    )
    ap.add_argument(
        "--idle-window-ms", type=int, default=300, help="Window for idle-open heuristic"
    )
    ap.add_argument(
        "--idle-ping-hex", default="00", help="Hex bytes to send for idle-open ping (default 00)"
    )

    ap.add_argument(
        "--duplex-smoke",
        action="store_true",
        help="After CONNECT, attempt a tiny bidirectional smoke test",
    )

    ap.add_argument("--jsonl", action="store_true")
    ap.add_argument("--no-color", action="store_true")

    args = ap.parse_args()

    # Prepare color
    col = Color(not args.no_color and sys.stdout.isatty())

    # Idle ping
    try:
        args.idle_ping = binascii.unhexlify(args.idle_ping_hex)
    except Exception:
        args.idle_ping = b"\x00"

    # TLS ports set
    try:
        args.tls_ports = set(parse_ports(args.tls_ports))
    except Exception:
        args.tls_ports = set(DEFAULT_TLS_PORTS)

    # SNI disable?
    if args.no_sni:
        args.sni = None

    # Resolve targets
    targets: List[Tuple[str, int]] = []
    if args.targets_json:
        for host, ports in load_targets_from_jsonl(args.targets_json):
            for p in ports:
                targets.append((host, p))
    else:
        if not args.target_host or not args.ports:
            print("either --targets-json or (--target-host AND --ports) required", file=sys.stderr)
            sys.exit(2)
        for p in parse_ports(args.ports):
            targets.append((args.target_host, p))

    # Shuffle to avoid lockstep on same subnets
    random.shuffle(targets)

    # Counters
    totals = defaultdict(int)
    services_counter: Dict[str, int] = defaultdict(int)

    # Thread pool
    def worker(hp: Tuple[str, int]) -> Tuple[str, Dict[str, object]]:
        host, port = hp
        try:
            return scan_one(args, col, services_counter, host, port)
        except Exception as e:
            line = f"ERROR {host}:{port:<5}          err={type(e).__name__}"
            jd = {
                "host": host,
                "port": port,
                "cstat": "ERROR",
                "code": None,
                "ttfb_ms": None,
                "service": None,
                "why": "exception",
                "snippet_ascii": "",
                "snippet_hex": "",
            }
            return line, jd

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        futs = [ex.submit(worker, hp) for hp in targets]
        for fut in concurrent.futures.as_completed(futs):
            line, jd = fut.result()
            cstat = jd.get("cstat")
            totals["total"] += 1
            if cstat == "OPEN":
                totals["OPEN"] += 1
            elif cstat == "DENY":
                totals["DENY"] += 1
            elif cstat == "TIMEOUT":
                totals["TIMEOUT"] += 1
            else:
                totals["ERROR"] += 1

            if args.jsonl:
                import json

                print(json.dumps(jd, separators=(",", ":")))
            else:
                print(line)

    # Summary
    if not args.jsonl:
        print(
            f"# Summary: total={totals['total']} OPEN={totals['OPEN']} DENY={totals['DENY']} "
            f"TIMEOUT={totals['TIMEOUT']} ERROR={totals['ERROR']}"
        )
        if services_counter:
            svc_bits = []
            # group a few common buckets
            buckets = ["http", "https", "ssh", "smtp", "banner", "tcp-open", "no-banner"]
            acc = 0
            for b in buckets:
                if services_counter[b]:
                    svc_bits.append(f"{b}={services_counter[b]}")
                    acc += services_counter[b]
            # anything else
            others = sum(v for k, v in services_counter.items() if k not in buckets)
            if others:
                svc_bits.append(f"other={others}")
            if svc_bits:
                print("# Services: " + " ".join(svc_bits))


if __name__ == "__main__":
    main()
