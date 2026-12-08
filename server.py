"""OPNsense Live Threat Map HTTP server and optional UDP syslog receiver."""

from __future__ import annotations

import hmac
import json
import mimetypes
import os
import socket
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from db import ThreatMapDB
from filters import IgnoreFilter
from geoip import GeoResolver
from parsers import parse_normalized_event, parse_raw_line

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PUBLIC_DIR = os.path.join(BASE_DIR, "public")


def load_dotenv(path: str) -> None:
    """Load simple KEY=VALUE lines from .env if present without overriding env."""
    if not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key and key not in os.environ:
                    os.environ[key] = value
    except OSError:
        pass


def _parse_csv_env(name: str) -> list[str]:
    raw = os.environ.get(name, "")
    return [part.strip() for part in raw.split(",") if part.strip()]


def _parse_float_env(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _parse_int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


class ThreatMapApp:
    """Holds shared config, DB, GeoResolver, and IgnoreFilter for the HTTP server."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or {}
        data_dir = str(cfg.get("data_dir") or os.environ.get("DATA_DIR") or os.path.join(BASE_DIR, "data"))
        db_path = str(cfg.get("db_path") or os.path.join(data_dir, "threat_map.db"))
        city_mmdb = str(
            cfg.get("city_mmdb")
            or os.environ.get("DBIP_CITY_MMDB")
            or os.path.join(data_dir, "dbip-city-lite.mmdb")
        )
        asn_mmdb = str(
            cfg.get("asn_mmdb")
            or os.environ.get("DBIP_ASN_MMDB")
            or os.path.join(data_dir, "dbip-asn-lite.mmdb")
        )
        geo_ttl_days = int(cfg.get("geo_cache_ttl_days") or _parse_int_env("GEO_CACHE_TTL_DAYS", 30))
        retention_days = int(cfg.get("retention_days") or _parse_int_env("RETENTION_DAYS", 30))

        wan_ifaces = cfg.get("wan_interfaces")
        if wan_ifaces is None:
            wan_ifaces = _parse_csv_env("WAN_INTERFACES")
        self.wan_interfaces: set[str] | None = (
            {i.lower() for i in wan_ifaces if i} if wan_ifaces else None
        )

        env_cidrs = cfg.get("ignore_cidrs")
        if env_cidrs is None:
            env_cidrs = _parse_csv_env("IGNORE_CIDRS")
        self.env_cidrs: list[str] = [str(c) for c in env_cidrs if str(c).strip()]

        self.ingest_api_key: str = str(
            cfg.get("ingest_api_key")
            if "ingest_api_key" in cfg
            else os.environ.get("INGEST_API_KEY", "")
        ).strip()

        self.home: dict[str, Any] = {
            "lat": float(cfg.get("home_lat") if "home_lat" in cfg else _parse_float_env("HOME_LAT", 40.7128)),
            "lon": float(cfg.get("home_lon") if "home_lon" in cfg else _parse_float_env("HOME_LON", -74.0060)),
            "label": str(cfg.get("home_label") or os.environ.get("HOME_LABEL") or "Home WAN"),
        }

        self.db = ThreatMapDB(db_path, retention_days=retention_days)
        self.ignore_filter = IgnoreFilter()
        self.db.sync_ignore_filter(self.ignore_filter, self.env_cidrs)
        self.geo = GeoResolver(
            city_mmdb_path=city_mmdb,
            asn_mmdb_path=asn_mmdb,
            cache_ttl_days=geo_ttl_days,
            db=self.db,
        )

        seed_demo = cfg.get("seed_demo")
        if seed_demo is None:
            seed_demo = os.environ.get("SEED_DEMO", "1").strip() == "1"
        if seed_demo:
            self.db.seed_demo_if_empty(ignore_filter=self.ignore_filter)

    def close(self) -> None:
        self.geo.close()
        self.db.close()

    def ingest_payload(self, raw_body: bytes, content_type: str) -> dict[str, Any]:
        """Parse and ingest JSON events or raw syslog lines."""
        text = raw_body.decode("utf-8", errors="replace").strip()
        if not text:
            return {"inserted": 0, "ignored": 0, "skipped": 0}

        events: list[dict[str, Any]] = []
        skipped = 0

        if "application/json" in content_type or text.startswith("{") or text.startswith("["):
            data = json.loads(text)
            if isinstance(data, list):
                items = data
            elif isinstance(data, dict):
                if isinstance(data.get("events"), list):
                    items = data["events"]
                elif isinstance(data.get("lines"), list):
                    items = data["lines"]
                else:
                    items = [data]
            else:
                raise ValueError("Unsupported JSON payload")

            for item in items:
                if isinstance(item, str):
                    ev = parse_raw_line(item, wan_interfaces=self.wan_interfaces)
                elif isinstance(item, dict):
                    ev = parse_normalized_event(item, wan_interfaces=self.wan_interfaces)
                else:
                    ev = None
                if ev is None:
                    skipped += 1
                else:
                    events.append(ev)
        else:
            for line in text.splitlines():
                ev = parse_raw_line(line, wan_interfaces=self.wan_interfaces)
                if ev is None:
                    skipped += 1
                else:
                    events.append(ev)

        res = self.db.ingest_events(
            events,
            ignore_filter=self.ignore_filter,
            geo_resolver=self.geo,
            is_demo=False,
        )
        return {"inserted": res["inserted"], "ignored": res["ignored"], "skipped": skipped}


class ThreatMapHandler(BaseHTTPRequestHandler):
    """HTTP request handler for static UI and REST API."""

    server_version = "OPNsenseThreatMap/1.0"

    @property
    def app(self) -> ThreatMapApp:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        if os.environ.get("THREAT_MAP_ACCESS_LOG") == "1":
            super().log_message(fmt, *args)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self, max_bytes: int = 4 * 1024 * 1024) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return b""
        if length > max_bytes:
            raise ValueError("Payload too large")
        return self.rfile.read(length)

    def _check_ingest_auth(self) -> bool:
        expected = self.app.ingest_api_key
        if not expected:
            return True
        provided = self.headers.get("X-API-Key", "").strip()
        if not provided:
            auth = self.headers.get("Authorization", "").strip()
            if auth.lower().startswith("bearer "):
                provided = auth[7:].strip()
        return bool(provided) and hmac.compare_digest(provided, expected)

    def _serve_static(self, raw_path: str) -> None:
        rel = unquote(raw_path).lstrip("/")
        if not rel:
            rel = "index.html"
        full_path = os.path.abspath(os.path.join(PUBLIC_DIR, rel))
        if not full_path.startswith(os.path.abspath(PUBLIC_DIR) + os.sep) and full_path != os.path.abspath(PUBLIC_DIR):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden"})
            return
        if not os.path.isfile(full_path):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        ctype, _ = mimetypes.guess_type(full_path)
        if full_path.endswith(".js"):
            ctype = "application/javascript; charset=utf-8"
        elif full_path.endswith(".css"):
            ctype = "text/css; charset=utf-8"
        elif full_path.endswith(".json"):
            ctype = "application/json; charset=utf-8"
        elif full_path.endswith(".html"):
            ctype = "text/html; charset=utf-8"
        elif not ctype:
            ctype = "application/octet-stream"

        with open(full_path, "rb") as fh:
            data = fh.read()

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if rel.startswith("vendor/"):
            self.send_header("Cache-Control", "public, max-age=86400")
        else:
            self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            overview = self.app.db.stats_overview()
            geo_status = self.app.geo.status()
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "home_label": self.app.home["label"],
                    "ingest_auth_required": bool(self.app.ingest_api_key),
                    **overview,
                    **geo_status,
                },
            )
            return

        if path == "/api/map":
            qs = parse_qs(parsed.query)
            window = (qs.get("window") or ["1h"])[0]
            payload = self.app.db.get_map_payload(
                window=window,
                ignore_filter=self.app.ignore_filter,
                home=self.app.home,
            )
            payload["geo_loaded"] = self.app.geo.status()
            payload["attribution"] = {
                "provider": "DB-IP",
                "url": "https://db-ip.com",
                "license": "CC BY 4.0",
            }
            self._send_json(HTTPStatus.OK, payload)
            return

        if path.startswith("/api/ip/"):
            ip_arg = unquote(path[len("/api/ip/") :]).strip()
            detail = self.app.db.get_ip_detail(ip_arg, ignore_filter=self.app.ignore_filter)
            if detail is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "IP not found in 24h window"})
                return
            self._send_json(HTTPStatus.OK, detail)
            return

        if path == "/api/ignores":
            self._send_json(
                HTTPStatus.OK,
                {
                    "custom_cidrs": self.app.db.list_ignored_cidrs(),
                    "env_cidrs_count": len(self.app.env_cidrs),
                    "builtin_private_hidden": True,
                },
            )
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/ingest":
            if not self._check_ingest_auth():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid or missing API key"})
                return
            try:
                body = self._read_body()
                ctype = (self.headers.get("Content-Type") or "").lower()
                result = self.app.ingest_payload(body, ctype)
                self._send_json(HTTPStatus.OK, {"status": "ok", **result})
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path == "/api/ignores":
            try:
                body = json.loads(self._read_body().decode("utf-8") or "{}")
                cidr = str(body.get("cidr") or "").strip()
                label = str(body.get("label") or "").strip()
                entry = self.app.db.add_ignored_cidr(cidr, label)
                self.app.db.sync_ignore_filter(self.app.ignore_filter, self.app.env_cidrs)
                self._send_json(HTTPStatus.CREATED, entry)
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path == "/api/geo/reload":
            if not self._check_ingest_auth():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid or missing API key"})
                return
            self.app.geo.reload()
            self._send_json(HTTPStatus.OK, {"status": "ok", **self.app.geo.status()})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/ignores":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        qs = parse_qs(parsed.query)
        cidr = (qs.get("cidr") or [""])[0].strip()
        if not cidr:
            try:
                body = json.loads(self._read_body().decode("utf-8") or "{}")
                cidr = str(body.get("cidr") or "").strip()
            except (ValueError, json.JSONDecodeError):
                cidr = ""
        if not cidr:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing cidr"})
            return

        removed = self.app.db.remove_ignored_cidr(cidr)
        self.app.db.sync_ignore_filter(self.app.ignore_filter, self.app.env_cidrs)
        self._send_json(HTTPStatus.OK, {"removed": removed, "cidr": cidr})


class ThreatMapServer(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying the ThreatMapApp reference."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], app: ThreatMapApp) -> None:
        self.app = app
        super().__init__(server_address, ThreatMapHandler)


def start_udp_syslog_listener(app: ThreatMapApp, host: str, port: int) -> threading.Event | None:
    """Optionally listen for UDP syslog packets (filterlog / Suricata EVE)."""
    if port <= 0:
        return None
    stop_event = threading.Event()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.settimeout(1.0)

    def _loop() -> None:
        try:
            while not stop_event.is_set():
                try:
                    data, _ = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                text = data.decode("utf-8", errors="replace")
                events = []
                for line in text.splitlines():
                    ev = parse_raw_line(line, wan_interfaces=app.wan_interfaces)
                    if ev is not None:
                        events.append(ev)
                if events:
                    app.db.ingest_events(
                        events,
                        ignore_filter=app.ignore_filter,
                        geo_resolver=app.geo,
                        is_demo=False,
                    )
        finally:
            sock.close()

    thread = threading.Thread(target=_loop, name="syslog-udp", daemon=True)
    thread.start()
    return stop_event


def main() -> None:
    load_dotenv(os.path.join(BASE_DIR, ".env"))
    host = os.environ.get("THREAT_MAP_HOST", "0.0.0.0")
    port = _parse_int_env("THREAT_MAP_PORT", 8087)
    syslog_port = _parse_int_env("SYSLOG_UDP_PORT", 0)
    syslog_host = os.environ.get("SYSLOG_UDP_HOST", "0.0.0.0")

    app = ThreatMapApp()
    syslog_stop = start_udp_syslog_listener(app, syslog_host, syslog_port)
    server = ThreatMapServer((host, port), app)
    print(f"OPNsense Threat Map listening on http://{host}:{port} (home={app.home['label']})")
    if syslog_port > 0:
        print(f"UDP syslog listener active on {syslog_host}:{syslog_port}")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if syslog_stop is not None:
            syslog_stop.set()
        server.server_close()
        app.close()


if __name__ == "__main__":
    main()
