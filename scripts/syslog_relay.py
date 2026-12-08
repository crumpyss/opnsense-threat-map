#!/usr/bin/env python3
"""Lightweight UDP syslog relay forwarding OPNsense filterlog + Suricata alerts to n8n or Threat Map."""

from __future__ import annotations

import argparse
import json
import os
import queue
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any

# Allow importing parsers.py from parent directory
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from parsers import parse_raw_line  # noqa: E402


def post_batch(url: str, events: list[dict[str, Any]], api_key: str = "") -> None:
    """POST a batch of normalized events as JSON."""
    payload = json.dumps({"events": events}).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        resp.read()


def run_relay(
    *,
    listen_host: str,
    listen_port: int,
    target_url: str,
    api_key: str = "",
    wan_interfaces: set[str] | None = None,
    flush_seconds: float = 5.0,
    batch_size: int = 50,
) -> None:
    """Listen on UDP syslog and flush parsed WAN block / Suricata alert batches."""
    event_q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=4096)
    stop = threading.Event()

    def _sender() -> None:
        buf: list[dict[str, Any]] = []
        last_flush = time.monotonic()
        while not stop.is_set():
            timeout = max(0.2, flush_seconds - (time.monotonic() - last_flush))
            try:
                item = event_q.get(timeout=timeout)
                buf.append(item)
            except queue.Empty:
                pass

            now = time.monotonic()
            if buf and (len(buf) >= batch_size or (now - last_flush) >= flush_seconds):
                chunk = buf[:batch_size]
                buf = buf[batch_size:]
                try:
                    post_batch(target_url, chunk, api_key=api_key)
                except (urllib.error.URLError, OSError) as exc:
                    print(f"[syslog_relay] POST failed ({len(chunk)} events): {exc}", file=sys.stderr)
                last_flush = now

    sender_thread = threading.Thread(target=_sender, daemon=True)
    sender_thread.start()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((listen_host, listen_port))
    print(f"Syslog relay listening UDP {listen_host}:{listen_port} -> {target_url}")

    try:
        while True:
            data, _ = sock.recvfrom(65535)
            for line in data.decode("utf-8", errors="replace").splitlines():
                ev = parse_raw_line(line, wan_interfaces=wan_interfaces)
                if ev is not None:
                    try:
                        event_q.put_nowait(ev)
                    except queue.Full:
                        pass
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="OPNsense/Suricata UDP syslog relay")
    parser.add_argument("--host", default="0.0.0.0", help="UDP listen host")
    parser.add_argument("--port", type=int, default=5514, help="UDP listen port")
    parser.add_argument("--target-url", required=True, help="n8n webhook or threat-map /api/ingest URL")
    parser.add_argument("--api-key", default=os.environ.get("INGEST_API_KEY", ""), help="Optional X-API-Key")
    parser.add_argument("--wan-ifaces", default=os.environ.get("WAN_INTERFACES", "igb0,vtnet0,wan"))
    parser.add_argument("--flush-seconds", type=float, default=5.0)
    args = parser.parse_args()

    ifaces = {x.strip().lower() for x in args.wan_ifaces.split(",") if x.strip()} or None
    run_relay(
        listen_host=args.host,
        listen_port=args.port,
        target_url=args.target_url,
        api_key=args.api_key,
        wan_interfaces=ifaces,
        flush_seconds=args.flush_seconds,
    )


if __name__ == "__main__":
    main()
