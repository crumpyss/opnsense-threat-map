"""Parsers for OPNsense filterlog syslog, Suricata EVE JSON, and normalized events."""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any

# Matches RFC 5424 or RFC 3164 syslog prefixes before filterlog payload
_FILTERLOG_RE = re.compile(r"(?:^|\s)filterlog(?:\[\d+\])?(?::|\s+\d+\s+-\s+-\s+|\s+)(.+)$")
_ISO_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")


def parse_timestamp(value: Any) -> tuple[str, int]:
    """Parse ISO8601 or epoch timestamp into (UTC ISO string, integer epoch seconds)."""
    if value is None or value == "":
        now = datetime.now(timezone.utc)
        return now.strftime("%Y-%m-%dT%H:%M:%SZ"), int(now.timestamp())

    if isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), int(dt.timestamp())

    text = str(value).strip()
    if text.isdigit():
        dt = datetime.fromtimestamp(float(text), tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), int(dt.timestamp())

    # Handle "+0000" timezone offsets without colon
    if re.search(r"[+-]\d{4}$", text):
        text = text[:-2] + ":" + text[-2:]
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"

    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), int(dt.timestamp())
    except ValueError:
        now = datetime.now(timezone.utc)
        return now.strftime("%Y-%m-%dT%H:%M:%SZ"), int(now.timestamp())


def _valid_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address((value or "").strip()))
    except ValueError:
        return None


def _parse_int(value: Any) -> int | None:
    try:
        if value is None or value == "":
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def _extract_syslog_timestamp(line: str) -> tuple[str, int]:
    match = _ISO_TS_RE.search(line)
    if match:
        return parse_timestamp(match.group(1))
    return parse_timestamp(None)


def parse_filterlog_line(
    line: str,
    *,
    wan_interfaces: set[str] | None = None,
) -> dict[str, Any] | None:
    """Parse an OPNsense/pfSense filterlog syslog line.

    Returns a normalized event dict for blocked inbound WAN traffic, or None if the
    line is not a blocked inbound filterlog event (e.g. pass/out/non-WAN).
    """
    text = (line or "").strip()
    if not text or "filterlog" not in text and "," not in text:
        return None

    ts_iso, ts_epoch = _extract_syslog_timestamp(text)
    payload = text
    match = _FILTERLOG_RE.search(text)
    if match:
        payload = match.group(1).strip()

    fields = [f.strip() for f in payload.split(",")]
    if len(fields) < 17:
        return None

    iface = fields[4]
    action = fields[6].lower()
    direction = fields[7].lower()
    ip_version = fields[8]

    if action != "block" or direction != "in":
        return None
    if wan_interfaces and iface.lower() not in wan_interfaces:
        return None

    proto = ""
    src_ip: str | None = None
    dst_port: int | None = None

    if ip_version == "4":
        if len(fields) < 20:
            return None
        proto = fields[16].lower()
        src_ip = _valid_ip(fields[18])
        if proto in {"tcp", "udp", "sctp"} and len(fields) >= 22:
            dst_port = _parse_int(fields[21])
    elif ip_version == "6":
        if len(fields) < 17:
            return None
        proto = fields[12].lower()
        src_ip = _valid_ip(fields[15])
        if proto in {"tcp", "udp", "sctp"} and len(fields) >= 19:
            dst_port = _parse_int(fields[18])
    else:
        return None

    if not src_ip:
        return None

    return {
        "ts": ts_iso,
        "ts_epoch": ts_epoch,
        "source": "filterlog",
        "src_ip": src_ip,
        "dst_port": dst_port,
        "proto": proto.upper() if proto else "OTHER",
        "action": "block",
        "interface": iface,
        "ids_signature": None,
        "ids_category": None,
        "ids_severity": None,
    }


def parse_suricata_eve(
    payload: str | dict[str, Any],
    *,
    wan_interfaces: set[str] | None = None,
) -> dict[str, Any] | None:
    """Parse a Suricata EVE JSON alert object or syslog line wrapping EVE JSON."""
    data: dict[str, Any] | None = None
    if isinstance(payload, dict):
        data = payload
    elif isinstance(payload, str):
        text = payload.strip()
        if not text:
            return None
        brace_idx = text.find("{")
        if brace_idx == -1:
            return None
        try:
            parsed = json.loads(text[brace_idx:])
            if isinstance(parsed, dict):
                data = parsed
        except json.JSONDecodeError:
            return None

    if not data:
        return None

    event_type = str(data.get("event_type") or "").lower()
    alert = data.get("alert")
    if event_type and event_type != "alert":
        return None
    if not isinstance(alert, dict):
        return None

    iface = str(data.get("in_iface") or data.get("interface") or "")
    if wan_interfaces and iface and iface.lower() not in wan_interfaces:
        return None

    src_ip = _valid_ip(str(data.get("src_ip") or ""))
    if not src_ip:
        return None

    ts_iso, ts_epoch = parse_timestamp(data.get("timestamp") or data.get("ts"))
    dst_port = _parse_int(data.get("dest_port") if data.get("dest_port") is not None else data.get("dst_port"))
    proto = str(data.get("proto") or "OTHER").upper()
    action = str(alert.get("action") or "alert").lower()

    return {
        "ts": ts_iso,
        "ts_epoch": ts_epoch,
        "source": "suricata",
        "src_ip": src_ip,
        "dst_port": dst_port,
        "proto": proto,
        "action": action,
        "interface": iface,
        "ids_signature": str(alert.get("signature") or "Suricata Alert")[:250],
        "ids_category": str(alert.get("category") or "")[:120] or None,
        "ids_severity": _parse_int(alert.get("severity")),
    }


def parse_normalized_event(
    item: dict[str, Any],
    *,
    wan_interfaces: set[str] | None = None,
) -> dict[str, Any] | None:
    """Normalize an already-structured event dict (e.g. from n8n)."""
    if not isinstance(item, dict):
        return None

    if "event_type" in item or isinstance(item.get("alert"), dict):
        return parse_suricata_eve(item, wan_interfaces=wan_interfaces)

    raw_line = item.get("raw") or item.get("line") or item.get("message")
    if isinstance(raw_line, str) and not item.get("src_ip"):
        return parse_raw_line(raw_line, wan_interfaces=wan_interfaces)

    src_ip = _valid_ip(str(item.get("src_ip") or item.get("ip") or ""))
    if not src_ip:
        return None

    iface = str(item.get("interface") or item.get("iface") or "")
    if wan_interfaces and iface and iface.lower() not in wan_interfaces:
        return None

    ts_iso, ts_epoch = parse_timestamp(item.get("ts") or item.get("timestamp"))
    source = str(item.get("source") or "filterlog").lower()
    if source not in {"filterlog", "suricata", "manual"}:
        source = "filterlog"

    action = str(item.get("action") or ("alert" if source == "suricata" else "block")).lower()
    if source == "filterlog" and action not in {"block", "drop", "reject"}:
        return None

    proto = str(item.get("proto") or item.get("protocol") or "OTHER").upper()
    dst_port = _parse_int(item.get("dst_port") if item.get("dst_port") is not None else item.get("port"))
    ids_sig = item.get("ids_signature") or item.get("signature")
    ids_cat = item.get("ids_category") or item.get("category")
    ids_sev = _parse_int(item.get("ids_severity") if item.get("ids_severity") is not None else item.get("severity"))

    return {
        "ts": ts_iso,
        "ts_epoch": ts_epoch,
        "source": source,
        "src_ip": src_ip,
        "dst_port": dst_port,
        "proto": proto,
        "action": action,
        "interface": iface,
        "ids_signature": str(ids_sig)[:250] if ids_sig else None,
        "ids_category": str(ids_cat)[:120] if ids_cat else None,
        "ids_severity": ids_sev,
    }


def parse_raw_line(
    line: str,
    *,
    wan_interfaces: set[str] | None = None,
) -> dict[str, Any] | None:
    """Auto-detect and parse either a Suricata EVE line or OPNsense filterlog line."""
    text = (line or "").strip()
    if not text:
        return None
    if "{" in text and ("\"alert\"" in text or "\"event_type\"" in text):
        parsed = parse_suricata_eve(text, wan_interfaces=wan_interfaces)
        if parsed is not None:
            return parsed
    return parse_filterlog_line(text, wan_interfaces=wan_interfaces)
