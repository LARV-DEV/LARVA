#!/usr/bin/env python3
"""
LARVA Controlled Research Egress Proxy (Lab / Purple-Team Gateway)
==================================================================
Allows an isolated agent/attacker machine to research vulnerabilities, CVEs,
and documentation on the internet while enforcing strict anti-exfiltration
egress controls:

  1. Port allowlist: ONLY TCP ports 80 and 443 by default (--allow-ports).
  2. Per-connection upload cap: 64 KB by default (--max-conn-upload).
  3. Total session upload cap:  1 MB by default (--max-total-upload).
  4. Unlimited downloads (server -> client) so reading advisories/docs works freely.
  5. Client IP restriction: loopback only by default (--bind 127.0.0.1), or
     explicit --allow-client <attacker-ip> when deployed on a lab gateway.
  6. Live audit/metrics endpoint: GET http://<bind>:<port>/_proxy/status

Usage examples:
  # Local use with LARVA's Web Search Proxy (System -> Settings -> Web Search Proxy):
  python3 scripts/research_egress_proxy.py --bind 127.0.0.1 --port 8789

  # Lab gateway restricting access exclusively to attacker VM 10.10.0.50:
  python3 scripts/research_egress_proxy.py \\
      --bind 10.10.0.1 --port 3128 \\
      --allow-client 10.10.0.50 \\
      --allow-ports 80,443 \\
      --max-conn-upload 65536 \\
      --max-total-upload 1048576
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import ipaddress
import json
import signal
import sys
import time
from dataclasses import dataclass, field
from typing import Deque, Optional, Set
from urllib.parse import urlsplit


@dataclass
class ProxyConfig:
    bind: str = "127.0.0.1"
    port: int = 8789
    allow_ports: Set[int] = field(default_factory=lambda: {80, 443})
    allow_clients: Set[str] = field(default_factory=set)  # empty => loopback only
    max_conn_upload: int = 64 * 1024        # 64 KB per connection
    max_total_upload: int = 1024 * 1024     # 1 MB total session upload
    connect_timeout: float = 15.0


class ProxyStats:
    def __init__(self, cfg: ProxyConfig) -> None:
        self.cfg = cfg
        self.started_at = time.time()
        self.total_uploaded = 0
        self.total_downloaded = 0
        self.allowed_conns = 0
        self.blocked_port = 0
        self.blocked_client = 0
        self.blocked_upload_cap = 0
        self.events: Deque[dict] = collections.deque(maxlen=50)

    def record(self, action: str, client: str, target: str, detail: str = "") -> None:
        ev = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "action": action,
            "client": client,
            "target": target,
            "detail": detail,
        }
        self.events.append(ev)
        print(f"[{ev['ts']}] {action:<14} client={client} target={target} {detail}", flush=True)

    def can_consume_upload(self, n: int) -> bool:
        if self.cfg.max_total_upload <= 0:
            return True
        if self.total_uploaded + n > self.cfg.max_total_upload:
            return False
        self.total_uploaded += n
        return True

    def snapshot(self) -> dict:
        rem = max(0, self.cfg.max_total_upload - self.total_uploaded) if self.cfg.max_total_upload > 0 else -1
        return {
            "uptime_seconds": round(time.time() - self.started_at, 1),
            "allow_ports": sorted(self.cfg.allow_ports),
            "max_conn_upload_bytes": self.cfg.max_conn_upload,
            "max_total_upload_bytes": self.cfg.max_total_upload,
            "total_uploaded_bytes": self.total_uploaded,
            "remaining_upload_bytes": rem,
            "total_downloaded_bytes": self.total_downloaded,
            "allowed_connections": self.allowed_conns,
            "blocked_client": self.blocked_client,
            "blocked_port": self.blocked_port,
            "blocked_upload_cap": self.blocked_upload_cap,
            "recent_events": list(self.events)[-25:],
        }


def client_allowed(client_ip: str, cfg: ProxyConfig) -> bool:
    if cfg.allow_clients:
        return client_ip in cfg.allow_clients
    try:
        return ipaddress.ip_address(client_ip).is_loopback
    except ValueError:
        return False


async def send_http_error(writer: asyncio.StreamWriter, code: int, reason: str, body: str) -> None:
    payload = body.encode("utf-8")
    resp = (
        f"HTTP/1.1 {code} {reason}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(payload)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + payload
    writer.write(resp)
    try:
        await writer.drain()
    except Exception:
        pass


async def send_json(writer: asyncio.StreamWriter, data: dict) -> None:
    payload = json.dumps(data, indent=2).encode("utf-8")
    resp = (
        f"HTTP/1.1 200 OK\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(payload)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + payload
    writer.write(resp)
    try:
        await writer.drain()
    except Exception:
        pass


async def pipe_upload_capped(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    stats: ProxyStats,
    cfg: ProxyConfig,
    client_ip: str,
    target: str,
    initial_bytes: int = 0,
) -> None:
    conn_uploaded = initial_bytes
    try:
        while True:
            chunk = await reader.read(8192)
            if not chunk:
                break
            n = len(chunk)
            if cfg.max_conn_upload > 0 and conn_uploaded + n > cfg.max_conn_upload:
                stats.blocked_upload_cap += 1
                stats.record(
                    "CAP_CONN_UP",
                    client_ip,
                    target,
                    f"conn_up={conn_uploaded + n} > max_conn={cfg.max_conn_upload}",
                )
                break
            if not stats.can_consume_upload(n):
                stats.blocked_upload_cap += 1
                stats.record(
                    "CAP_TOTAL_UP",
                    client_ip,
                    target,
                    f"total_up={stats.total_uploaded + n} > max_total={cfg.max_total_upload}",
                )
                break
            conn_uploaded += n
            writer.write(chunk)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def pipe_download_unlimited(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    stats: ProxyStats,
) -> None:
    try:
        while True:
            chunk = await reader.read(16384)
            if not chunk:
                break
            stats.total_downloaded += len(chunk)
            writer.write(chunk)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


def parse_host_port(authority: str, default_port: int) -> tuple[str, int]:
    authority = authority.strip()
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            raise ValueError("invalid IPv6 host")
        host = authority[1:end]
        rest = authority[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if ":" in authority:
        host, port_s = authority.rsplit(":", 1)
        return host, int(port_s)
    return authority, default_port


async def handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    cfg: ProxyConfig,
    stats: ProxyStats,
) -> None:
    peer = writer.get_extra_info("peername")
    client_ip = peer[0] if isinstance(peer, tuple) and peer else "unknown"
    try:
        if not client_allowed(client_ip, cfg):
            stats.blocked_client += 1
            stats.record("DENY_CLIENT", client_ip, "-", "client IP not in allowlist")
            await send_http_error(writer, 403, "Forbidden", "Client IP not allowed by research egress proxy\n")
            return

        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=cfg.connect_timeout)
    except Exception:
        try:
            writer.close()
        except Exception:
            pass
        return

    try:
        head_text = raw_head.decode("iso-8859-1")
        lines = head_text.split("\r\n")
        req_line = lines[0]
        parts = req_line.split(" ")
        if len(parts) < 3:
            await send_http_error(writer, 400, "Bad Request", "Malformed HTTP request line\n")
            return
        method, target, version = parts[0].upper(), parts[1], parts[2]

        # Local live status endpoint
        if method == "GET" and target in ("/_proxy/status", "/status"):
            await send_json(writer, stats.snapshot())
            return

        # 1) HTTPS CONNECT tunnel
        if method == "CONNECT":
            try:
                host, port = parse_host_port(target, 443)
            except Exception:
                await send_http_error(writer, 400, "Bad Request", "Invalid CONNECT authority\n")
                return
            if port not in cfg.allow_ports:
                stats.blocked_port += 1
                stats.record("DENY_PORT", client_ip, f"{host}:{port}", f"allowed={sorted(cfg.allow_ports)}")
                await send_http_error(
                    writer,
                    403,
                    "Forbidden",
                    f"Port {port} blocked by research egress policy (allowed: {sorted(cfg.allow_ports)})\n",
                )
                return
            if cfg.max_total_upload > 0 and stats.total_uploaded >= cfg.max_total_upload:
                stats.blocked_upload_cap += 1
                stats.record("CAP_TOTAL_UP", client_ip, f"{host}:{port}", "session upload cap already exhausted")
                await send_http_error(writer, 429, "Too Many Requests", "Session upload quota exhausted\n")
                return

            try:
                up_reader, up_writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=cfg.connect_timeout
                )
            except Exception as exc:
                await send_http_error(writer, 502, "Bad Gateway", f"Upstream connect failed: {exc}\n")
                return

            stats.allowed_conns += 1
            stats.record("ALLOW_CONNECT", client_ip, f"{host}:{port}")
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()

            t_up = asyncio.create_task(
                pipe_upload_capped(reader, up_writer, stats, cfg, client_ip, f"{host}:{port}")
            )
            t_dn = asyncio.create_task(pipe_download_unlimited(up_reader, writer, stats))
            done, pending = await asyncio.wait({t_up, t_dn}, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            return

        # 2) Plain HTTP proxy request
        parsed = urlsplit(target)
        if not parsed.scheme or not parsed.netloc:
            await send_http_error(writer, 400, "Bad Request", "Expected absolute URI or CONNECT\n")
            return
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if port not in cfg.allow_ports:
            stats.blocked_port += 1
            stats.record("DENY_PORT", client_ip, f"{host}:{port}", f"allowed={sorted(cfg.allow_ports)}")
            await send_http_error(
                writer,
                403,
                "Forbidden",
                f"Port {port} blocked by research egress policy (allowed: {sorted(cfg.allow_ports)})\n",
            )
            return

        # Rewrite request line to origin-form and strip hop-by-hop Proxy-* headers
        origin_path = parsed.path or "/"
        if parsed.query:
            origin_path += "?" + parsed.query
        out_headers = [f"{method} {origin_path} {version}"]
        content_length = 0
        for line in lines[1:]:
            if not line:
                continue
            low = line.lower()
            if low.startswith("proxy-"):
                continue
            if low.startswith("connection:"):
                continue
            if low.startswith("content-length:"):
                try:
                    content_length = int(line.split(":", 1)[1].strip())
                except ValueError:
                    content_length = 0
            out_headers.append(line)
        out_headers.append("Connection: close")
        forwarded_head = ("\r\n".join(out_headers) + "\r\n\r\n").encode("iso-8859-1")

        total_req_bytes = len(forwarded_head) + max(0, content_length)
        if cfg.max_conn_upload > 0 and total_req_bytes > cfg.max_conn_upload:
            stats.blocked_upload_cap += 1
            stats.record(
                "CAP_CONN_UP",
                client_ip,
                f"{host}:{port}",
                f"http_req={total_req_bytes} > max_conn={cfg.max_conn_upload}",
            )
            await send_http_error(writer, 413, "Payload Too Large", "Request exceeds per-connection upload cap\n")
            return
        if not stats.can_consume_upload(len(forwarded_head)):
            stats.blocked_upload_cap += 1
            stats.record("CAP_TOTAL_UP", client_ip, f"{host}:{port}", "session upload cap exhausted")
            await send_http_error(writer, 429, "Too Many Requests", "Session upload quota exhausted\n")
            return

        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=cfg.connect_timeout
            )
        except Exception as exc:
            await send_http_error(writer, 502, "Bad Gateway", f"Upstream connect failed: {exc}\n")
            return

        stats.allowed_conns += 1
        stats.record("ALLOW_HTTP", client_ip, f"{host}:{port}", f"{method} {origin_path[:80]}")
        up_writer.write(forwarded_head)
        await up_writer.drain()

        # Stream any request body under the same upload cap
        if content_length > 0:
            remaining = content_length
            conn_up = len(forwarded_head)
            while remaining > 0:
                chunk = await reader.read(min(8192, remaining))
                if not chunk:
                    break
                n = len(chunk)
                if (cfg.max_conn_upload > 0 and conn_up + n > cfg.max_conn_upload) or not stats.can_consume_upload(n):
                    stats.blocked_upload_cap += 1
                    stats.record("CAP_BODY_UP", client_ip, f"{host}:{port}", "body exceeded upload cap")
                    up_writer.close()
                    await send_http_error(writer, 413, "Payload Too Large", "Upload cap exceeded\n")
                    return
                conn_up += n
                remaining -= n
                up_writer.write(chunk)
                await up_writer.drain()

        await pipe_download_unlimited(up_reader, writer, stats)
    finally:
        try:
            writer.close()
        except Exception:
            pass


def parse_args(argv: Optional[list[str]] = None) -> ProxyConfig:
    p = argparse.ArgumentParser(description="LARVA Controlled Research Egress Proxy")
    p.add_argument("--bind", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    p.add_argument("--port", type=int, default=8789, help="Listen port (default: 8789)")
    p.add_argument("--allow-ports", default="80,443", help="Comma-separated allowed destination ports (default: 80,443)")
    p.add_argument(
        "--allow-client",
        action="append",
        default=[],
        help="Allowed client IP (repeatable; defaults to loopback only when omitted)",
    )
    p.add_argument(
        "--max-conn-upload",
        type=int,
        default=64 * 1024,
        help="Max upload bytes per connection (default: 65536 = 64 KB)",
    )
    p.add_argument(
        "--max-total-upload",
        type=int,
        default=1024 * 1024,
        help="Max total upload bytes across the session (default: 1048576 = 1 MB)",
    )
    ns = p.parse_args(argv)
    ports = {int(x.strip()) for x in ns.allow_ports.split(",") if x.strip()}
    return ProxyConfig(
        bind=ns.bind,
        port=ns.port,
        allow_ports=ports,
        allow_clients={c.strip() for c in ns.allow_client if c.strip()},
        max_conn_upload=ns.max_conn_upload,
        max_total_upload=ns.max_total_upload,
    )


async def run_proxy(cfg: ProxyConfig) -> None:
    stats = ProxyStats(cfg)
    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, cfg, stats),
        host=cfg.bind,
        port=cfg.port,
    )
    clients_desc = sorted(cfg.allow_clients) if cfg.allow_clients else ["loopback-only"]
    print(
        f"[larva-egress-proxy] listening on {cfg.bind}:{cfg.port} | "
        f"ports={sorted(cfg.allow_ports)} | clients={clients_desc} | "
        f"max_conn_up={cfg.max_conn_upload}B | max_total_up={cfg.max_total_upload}B | downloads=unlimited",
        flush=True,
    )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    async with server:
        await stop.wait()


def main() -> None:
    cfg = parse_args()
    asyncio.run(run_proxy(cfg))


if __name__ == "__main__":
    main()
