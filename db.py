"""SQLite persistence, 30-day geo cache, aggregations, and synthetic demo seeder."""

from __future__ import annotations

import ipaddress
import os
import sqlite3
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from filters import IgnoreFilter, parse_cidr
from geoip import GeoResolver
from threat_rules import evaluate_threat_level, port_label, port_service_name

WINDOW_SECONDS: dict[str, int] = {
    "15m": 15 * 60,
    "1h": 60 * 60,
    "24h": 24 * 60 * 60,
}


def _iso_utc(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ThreatMapDB:
    """Thread-safe SQLite storage for blocked WAN/IDS events and geo cache."""

    def __init__(self, db_path: str, *, retention_days: int = 30) -> None:
        self.db_path = db_path
        self.retention_seconds = max(1, int(retention_days)) * 86400
        self._lock = threading.RLock()
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._init_schema()

    def close(self) -> None:
        """Close the SQLite connection."""
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                ts_epoch INTEGER NOT NULL,
                source TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_port INTEGER,
                proto TEXT NOT NULL,
                action TEXT NOT NULL,
                interface TEXT NOT NULL DEFAULT '',
                ids_signature TEXT,
                ids_category TEXT,
                ids_severity INTEGER,
                country_code TEXT,
                country_name TEXT,
                city TEXT,
                lat REAL,
                lon REAL,
                asn INTEGER,
                as_org TEXT,
                is_demo INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_epoch DESC);
            CREATE INDEX IF NOT EXISTS idx_events_ip_ts ON events(src_ip, ts_epoch DESC);

            CREATE TABLE IF NOT EXISTS geo_cache (
                ip TEXT PRIMARY KEY,
                country_code TEXT,
                country_name TEXT,
                city TEXT,
                lat REAL,
                lon REAL,
                asn INTEGER,
                as_org TEXT,
                updated_epoch INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ignored_cidrs (
                cidr TEXT PRIMARY KEY,
                label TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def get_cached_geo(self, ip_str: str, *, min_updated_epoch: int) -> dict[str, Any] | None:
        """Fetch cached geo entry if fresher than min_updated_epoch."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT country_code, country_name, city, lat, lon, asn, as_org
                FROM geo_cache
                WHERE ip = ? AND updated_epoch >= ?
                """,
                (ip_str, min_updated_epoch),
            ).fetchone()
        if row is None:
            return None
        return dict(row)

    def put_cached_geo(self, ip_str: str, geo: dict[str, Any], *, updated_epoch: int) -> None:
        """Insert or update a 30-day cached geo entry."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO geo_cache (
                    ip, country_code, country_name, city, lat, lon, asn, as_org, updated_epoch
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    country_code = excluded.country_code,
                    country_name = excluded.country_name,
                    city = excluded.city,
                    lat = excluded.lat,
                    lon = excluded.lon,
                    asn = excluded.asn,
                    as_org = excluded.as_org,
                    updated_epoch = excluded.updated_epoch
                """,
                (
                    ip_str,
                    geo.get("country_code"),
                    geo.get("country_name"),
                    geo.get("city"),
                    geo.get("lat"),
                    geo.get("lon"),
                    geo.get("asn"),
                    geo.get("as_org"),
                    int(updated_epoch),
                ),
            )
            self._conn.commit()

    def list_ignored_cidrs(self) -> list[dict[str, str]]:
        """Return all user-configured ignored CIDRs stored in SQLite."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT cidr, label, created_at FROM ignored_cidrs ORDER BY created_at DESC, cidr ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def add_ignored_cidr(self, cidr: str, label: str = "") -> dict[str, str]:
        """Validate and persist a CIDR to hide from the map."""
        canonical = str(parse_cidr(cidr))
        now_iso = _iso_utc(int(time.time()))
        clean_label = (label or "").strip()[:120]
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ignored_cidrs (cidr, label, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cidr) DO UPDATE SET label = excluded.label
                """,
                (canonical, clean_label, now_iso),
            )
            self._conn.commit()
        return {"cidr": canonical, "label": clean_label, "created_at": now_iso}

    def remove_ignored_cidr(self, cidr: str) -> bool:
        """Delete a CIDR from ignored_cidrs."""
        try:
            canonical = str(parse_cidr(cidr))
        except ValueError:
            canonical = cidr.strip()
        with self._lock:
            cur = self._conn.execute("DELETE FROM ignored_cidrs WHERE cidr = ?", (canonical,))
            self._conn.commit()
            return cur.rowcount > 0

    def sync_ignore_filter(self, ignore_filter: IgnoreFilter, env_cidrs: list[str]) -> None:
        """Merge env IGNORE_CIDRS and DB ignored_cidrs into ignore_filter."""
        db_entries = [row["cidr"] for row in self.list_ignored_cidrs()]
        ignore_filter.set_custom_cidrs([*env_cidrs, *db_entries])

    def ingest_events(
        self,
        events: list[dict[str, Any]],
        *,
        ignore_filter: IgnoreFilter,
        geo_resolver: GeoResolver | None = None,
        is_demo: bool = False,
        now_epoch: int | None = None,
    ) -> dict[str, int]:
        """Filter, geolocate, and store a batch of normalized events."""
        now = int(now_epoch if now_epoch is not None else time.time())
        inserted = 0
        ignored = 0
        to_insert: list[tuple[Any, ...]] = []

        for ev in events:
            src_ip = str(ev.get("src_ip") or "").strip()
            if not src_ip or ignore_filter.is_ignored(src_ip):
                ignored += 1
                continue

            geo: dict[str, Any] = {
                "country_code": ev.get("country_code"),
                "country_name": ev.get("country_name"),
                "city": ev.get("city"),
                "lat": ev.get("lat"),
                "lon": ev.get("lon"),
                "asn": ev.get("asn"),
                "as_org": ev.get("as_org"),
            }
            if geo_resolver is not None and (geo["lat"] is None or geo["lon"] is None):
                resolved = geo_resolver.resolve(src_ip, now_epoch=now)
                for key in geo:
                    if geo[key] is None and resolved.get(key) is not None:
                        geo[key] = resolved[key]

            to_insert.append(
                (
                    str(ev["ts"]),
                    int(ev["ts_epoch"]),
                    str(ev.get("source") or "filterlog"),
                    src_ip,
                    ev.get("dst_port"),
                    str(ev.get("proto") or "OTHER").upper(),
                    str(ev.get("action") or "block").lower(),
                    str(ev.get("interface") or ""),
                    ev.get("ids_signature"),
                    ev.get("ids_category"),
                    ev.get("ids_severity"),
                    geo.get("country_code"),
                    geo.get("country_name"),
                    geo.get("city"),
                    geo.get("lat"),
                    geo.get("lon"),
                    geo.get("asn"),
                    geo.get("as_org"),
                    1 if is_demo else 0,
                )
            )

        if to_insert:
            with self._lock:
                self._conn.executemany(
                    """
                    INSERT INTO events (
                        ts, ts_epoch, source, src_ip, dst_port, proto, action, interface,
                        ids_signature, ids_category, ids_severity,
                        country_code, country_name, city, lat, lon, asn, as_org, is_demo
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    to_insert,
                )
                if not is_demo:
                    self._conn.execute("DELETE FROM events WHERE is_demo = 1")
                self._conn.execute(
                    "DELETE FROM events WHERE ts_epoch < ?",
                    (now - self.retention_seconds,),
                )
                self._conn.commit()
            inserted = len(to_insert)

        return {"inserted": inserted, "ignored": ignored}

    def stats_overview(self) -> dict[str, Any]:
        """Return basic event counts and mode status for /api/health."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS total_events,
                       COALESCE(SUM(CASE WHEN is_demo = 1 THEN 1 ELSE 0 END), 0) AS demo_events,
                       MAX(ts) AS latest_ts
                FROM events
                """
            ).fetchone()
        total = int(row["total_events"]) if row else 0
        demo = int(row["demo_events"]) if row else 0
        return {
            "total_events": total,
            "demo_mode": total > 0 and demo == total,
            "latest_ts": row["latest_ts"] if row else None,
        }

    def _fetch_rows_since(self, since_epoch: int, ignore_filter: IgnoreFilter | None) -> list[sqlite3.Row]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, ts, ts_epoch, source, src_ip, dst_port, proto, action, interface,
                       ids_signature, ids_category, ids_severity,
                       country_code, country_name, city, lat, lon, asn, as_org, is_demo
                FROM events
                WHERE ts_epoch >= ?
                ORDER BY ts_epoch DESC, id DESC
                """,
                (since_epoch,),
            ).fetchall()
        if ignore_filter is None:
            return rows
        return [r for r in rows if not ignore_filter.is_ignored(r["src_ip"])]

    @staticmethod
    def _compute_ip_scores(rows_24h: list[sqlite3.Row]) -> dict[str, dict[str, Any]]:
        """Aggregate 24h metrics per IP and compute deterministic threat levels."""
        buckets: dict[str, dict[str, Any]] = {}
        for r in rows_24h:
            ip = r["src_ip"]
            entry = buckets.get(ip)
            if entry is None:
                entry = {
                    "hits": 0,
                    "ports": set(),
                    "ids_alerts": 0,
                    "min_severity": None,
                    "signatures": [],
                }
                buckets[ip] = entry
            entry["hits"] += 1
            if r["dst_port"]:
                entry["ports"].add(int(r["dst_port"]))
            if r["source"] == "suricata" or r["ids_signature"]:
                entry["ids_alerts"] += 1
                sev = r["ids_severity"]
                if sev is not None:
                    if entry["min_severity"] is None or int(sev) < entry["min_severity"]:
                        entry["min_severity"] = int(sev)
                sig = r["ids_signature"]
                if sig and sig not in entry["signatures"]:
                    entry["signatures"].append(sig)

        scores: dict[str, dict[str, Any]] = {}
        for ip, entry in buckets.items():
            level, reasons = evaluate_threat_level(
                hit_count_24h=entry["hits"],
                distinct_ports_24h=len(entry["ports"]),
                ports=entry["ports"],
                ids_alert_count=entry["ids_alerts"],
                min_ids_severity=entry["min_severity"],
                ids_signatures=entry["signatures"],
            )
            scores[ip] = {
                "threat_level": level,
                "threat_reasons": reasons,
                "hits_24h": entry["hits"],
            }
        return scores

    def get_map_payload(
        self,
        *,
        window: str = "1h",
        ignore_filter: IgnoreFilter | None = None,
        home: dict[str, Any],
        now_epoch: int | None = None,
    ) -> dict[str, Any]:
        """Build the full dashboard payload: live 15m replay + window stats."""
        now = int(now_epoch if now_epoch is not None else time.time())
        win_key = window if window in WINDOW_SECONDS else "1h"
        win_sec = WINDOW_SECONDS[win_key]
        since_24h = now - WINDOW_SECONDS["24h"]
        since_win = now - win_sec
        since_15m = now - WINDOW_SECONDS["15m"]

        rows_24h = self._fetch_rows_since(since_24h, ignore_filter)
        ip_scores = self._compute_ip_scores(rows_24h)
        rows_win = [r for r in rows_24h if r["ts_epoch"] >= since_win]
        rows_15m = [r for r in rows_24h if r["ts_epoch"] >= since_15m]

        replay_slice = list(reversed(rows_15m[:300]))
        live_events: list[dict[str, Any]] = []
        for r in replay_slice:
            score = ip_scores.get(r["src_ip"], {"threat_level": "LOW", "threat_reasons": []})
            live_events.append(
                {
                    "id": r["id"],
                    "ts": r["ts"],
                    "ts_epoch": r["ts_epoch"],
                    "source": r["source"],
                    "src_ip": r["src_ip"],
                    "dst_port": r["dst_port"],
                    "port_label": port_label(r["dst_port"]),
                    "proto": r["proto"],
                    "ids_signature": r["ids_signature"],
                    "ids_severity": r["ids_severity"],
                    "country_code": r["country_code"] or "??",
                    "country_name": r["country_name"] or "Unknown",
                    "city": r["city"] or "Unknown",
                    "lat": r["lat"],
                    "lon": r["lon"],
                    "asn": r["asn"],
                    "as_org": r["as_org"] or "Unknown ASN",
                    "threat_level": score["threat_level"],
                }
            )

        ip_agg: dict[str, dict[str, Any]] = {}
        country_agg: dict[tuple[str, str], dict[str, Any]] = {}
        port_agg: dict[tuple[int, str], dict[str, Any]] = {}
        ids_alerts_count = 0
        recent_feed: list[dict[str, Any]] = []

        for idx, r in enumerate(rows_win):
            ip = r["src_ip"]
            is_ids = r["source"] == "suricata" or bool(r["ids_signature"])
            if is_ids:
                ids_alerts_count += 1

            score = ip_scores.get(ip, {"threat_level": "LOW", "threat_reasons": []})
            if idx < 45:
                recent_feed.append(
                    {
                        "id": r["id"],
                        "ts": r["ts"],
                        "source": r["source"],
                        "src_ip": ip,
                        "dst_port": r["dst_port"],
                        "port_label": port_label(r["dst_port"]),
                        "proto": r["proto"],
                        "ids_signature": r["ids_signature"],
                        "country_code": r["country_code"] or "??",
                        "country_name": r["country_name"] or "Unknown",
                        "city": r["city"] or "Unknown",
                        "as_org": r["as_org"] or "Unknown ASN",
                        "threat_level": score["threat_level"],
                    }
                )

            ip_entry = ip_agg.get(ip)
            if ip_entry is None:
                ip_entry = {
                    "ip": ip,
                    "hits": 0,
                    "country_code": r["country_code"] or "??",
                    "country_name": r["country_name"] or "Unknown",
                    "city": r["city"] or "Unknown",
                    "lat": r["lat"],
                    "lon": r["lon"],
                    "asn": r["asn"],
                    "as_org": r["as_org"] or "Unknown ASN",
                    "ports": defaultdict(int),
                    "ids_alerts": 0,
                    "ids_signatures": [],
                    "last_seen": r["ts"],
                    "threat_level": score["threat_level"],
                    "threat_reasons": score["threat_reasons"],
                }
                ip_agg[ip] = ip_entry
            ip_entry["hits"] += 1
            if r["dst_port"]:
                ip_entry["ports"][int(r["dst_port"])] += 1
            if is_ids:
                ip_entry["ids_alerts"] += 1
                if r["ids_signature"] and r["ids_signature"] not in ip_entry["ids_signatures"]:
                    ip_entry["ids_signatures"].append(r["ids_signature"])

            cc = r["country_code"] or "??"
            cname = r["country_name"] or "Unknown"
            ckey = (cc, cname)
            centry = country_agg.get(ckey)
            if centry is None:
                centry = {"country_code": cc, "country_name": cname, "hits": 0, "ips": set()}
                country_agg[ckey] = centry
            centry["hits"] += 1
            centry["ips"].add(ip)

            if r["dst_port"]:
                pnum = int(r["dst_port"])
                pkey = (pnum, r["proto"] or "TCP")
                pentry = port_agg.get(pkey)
                if pentry is None:
                    pentry = {
                        "port": pnum,
                        "service": port_service_name(pnum) or "Other",
                        "proto": r["proto"] or "TCP",
                        "hits": 0,
                        "ips": set(),
                    }
                    port_agg[pkey] = pentry
                pentry["hits"] += 1
                pentry["ips"].add(ip)

        top_ips_sorted = sorted(
            ip_agg.values(),
            key=lambda x: (-x["hits"], -(1 if x["threat_level"] == "HIGH" else 0), x["ip"]),
        )[:25]
        top_ips = []
        for entry in top_ips_sorted:
            sorted_ports = sorted(entry["ports"].items(), key=lambda kv: (-kv[1], kv[0]))[:6]
            top_ips.append(
                {
                    "ip": entry["ip"],
                    "hits": entry["hits"],
                    "country_code": entry["country_code"],
                    "country_name": entry["country_name"],
                    "city": entry["city"],
                    "lat": entry["lat"],
                    "lon": entry["lon"],
                    "asn": entry["asn"],
                    "as_org": entry["as_org"],
                    "ports": [
                        {"port": p, "label": port_label(p), "hits": c} for p, c in sorted_ports
                    ],
                    "ids_alerts": entry["ids_alerts"],
                    "ids_signatures": entry["ids_signatures"][:5],
                    "last_seen": entry["last_seen"],
                    "threat_level": entry["threat_level"],
                    "threat_reasons": entry["threat_reasons"],
                }
            )

        top_countries = [
            {
                "country_code": c["country_code"],
                "country_name": c["country_name"],
                "hits": c["hits"],
                "unique_ips": len(c["ips"]),
            }
            for c in sorted(country_agg.values(), key=lambda x: (-x["hits"], x["country_code"]))[:15]
        ]

        top_ports = [
            {
                "port": p["port"],
                "service": p["service"],
                "proto": p["proto"],
                "hits": p["hits"],
                "unique_ips": len(p["ips"]),
            }
            for p in sorted(port_agg.values(), key=lambda x: (-x["hits"], x["port"]))[:15]
        ]

        threat_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for entry in ip_agg.values():
            threat_counts[entry["threat_level"]] += 1

        demo_mode = any(r["is_demo"] == 1 for r in rows_24h) and all(r["is_demo"] == 1 for r in rows_24h)

        return {
            "generated_at": _iso_utc(now),
            "window": win_key,
            "demo_mode": demo_mode,
            "home": home,
            "live_events": live_events,
            "stats": {
                "summary": {
                    "total_hits": len(rows_win),
                    "live_15m_hits": len(rows_15m),
                    "unique_ips": len(ip_agg),
                    "ids_alerts": ids_alerts_count,
                    "threat_counts": threat_counts,
                },
                "top_ips": top_ips,
                "top_countries": top_countries,
                "top_ports": top_ports,
                "recent_feed": recent_feed,
            },
        }

    def get_ip_detail(
        self,
        ip_str: str,
        *,
        ignore_filter: IgnoreFilter | None = None,
        now_epoch: int | None = None,
    ) -> dict[str, Any] | None:
        """Return detailed 24h history, geo/ASN, ports, IDS signatures, and AbuseIPDB link."""
        try:
            canonical_ip = str(ipaddress.ip_address(ip_str.strip()))
        except ValueError:
            return None

        if ignore_filter is not None and ignore_filter.is_ignored(canonical_ip):
            return None

        now = int(now_epoch if now_epoch is not None else time.time())
        since_24h = now - WINDOW_SECONDS["24h"]
        since_1h = now - WINDOW_SECONDS["1h"]
        since_15m = now - WINDOW_SECONDS["15m"]

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, ts, ts_epoch, source, src_ip, dst_port, proto, action, interface,
                       ids_signature, ids_category, ids_severity,
                       country_code, country_name, city, lat, lon, asn, as_org
                FROM events
                WHERE src_ip = ? AND ts_epoch >= ?
                ORDER BY ts_epoch DESC, id DESC
                """,
                (canonical_ip, since_24h),
            ).fetchall()

        if not rows:
            return None

        first = rows[0]
        hits_15m = sum(1 for r in rows if r["ts_epoch"] >= since_15m)
        hits_1h = sum(1 for r in rows if r["ts_epoch"] >= since_1h)
        hits_24h = len(rows)

        ports_map: dict[tuple[int, str], int] = defaultdict(int)
        sigs_map: dict[str, dict[str, Any]] = {}
        min_sev: int | None = None
        ids_alerts = 0
        distinct_ports: set[int] = set()

        for r in rows:
            if r["dst_port"]:
                p = int(r["dst_port"])
                distinct_ports.add(p)
                ports_map[(p, r["proto"] or "TCP")] += 1
            if r["source"] == "suricata" or r["ids_signature"]:
                ids_alerts += 1
                sev = r["ids_severity"]
                if sev is not None and (min_sev is None or int(sev) < min_sev):
                    min_sev = int(sev)
                sig = r["ids_signature"] or "Suricata Alert"
                s_entry = sigs_map.get(sig)
                if s_entry is None:
                    s_entry = {
                        "signature": sig,
                        "category": r["ids_category"],
                        "severity": sev,
                        "count": 0,
                    }
                    sigs_map[sig] = s_entry
                s_entry["count"] += 1

        level, reasons = evaluate_threat_level(
            hit_count_24h=hits_24h,
            distinct_ports_24h=len(distinct_ports),
            ports=distinct_ports,
            ids_alert_count=ids_alerts,
            min_ids_severity=min_sev,
            ids_signatures=list(sigs_map.keys()),
        )

        ports = [
            {
                "port": p,
                "proto": proto,
                "service": port_service_name(p) or "Other",
                "label": port_label(p),
                "hits": cnt,
            }
            for (p, proto), cnt in sorted(ports_map.items(), key=lambda kv: (-kv[1], kv[0][0]))
        ]

        return {
            "ip": canonical_ip,
            "country_code": first["country_code"] or "??",
            "country_name": first["country_name"] or "Unknown",
            "city": first["city"] or "Unknown",
            "lat": first["lat"],
            "lon": first["lon"],
            "asn": first["asn"],
            "as_org": first["as_org"] or "Unknown ASN",
            "threat_level": level,
            "threat_reasons": reasons,
            "counts": {
                "last_15m": hits_15m,
                "last_1h": hits_1h,
                "last_24h": hits_24h,
                "ids_alerts_24h": ids_alerts,
            },
            "ports": ports,
            "ids_signatures": sorted(sigs_map.values(), key=lambda x: (-x["count"], x["signature"])),
            "recent_hits": [
                {
                    "ts": r["ts"],
                    "source": r["source"],
                    "dst_port": r["dst_port"],
                    "port_label": port_label(r["dst_port"]),
                    "proto": r["proto"],
                    "action": r["action"],
                    "ids_signature": r["ids_signature"],
                    "ids_severity": r["ids_severity"],
                }
                for r in rows[:25]
            ],
            "abuseipdb_url": f"https://www.abuseipdb.com/check/{canonical_ip}",
        }

    def seed_demo_if_empty(self, *, ignore_filter: IgnoreFilter, now_epoch: int | None = None) -> int:
        """Populate synthetic RFC 5737 demo events when DB has zero events."""
        with self._lock:
            count = self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if count > 0:
                return 0

        now = int(now_epoch if now_epoch is not None else time.time())

        actors = [
            {
                "ip": "198.51.100.14",
                "cc": "DE",
                "cname": "Germany",
                "city": "Frankfurt",
                "lat": 50.1109,
                "lon": 8.6821,
                "asn": 24940,
                "org": "Demo Cloud Frankfurt GmbH",
                "ports": [(22, "TCP"), (2222, "TCP"), (445, "TCP"), (3389, "TCP"), (2375, "TCP"), (80, "TCP")],
                "hits_15m": 8,
                "hits_1h": 12,
                "hits_24h": 14,
                "ids": ("ET SCAN Potential SSH Scan", "Attempted Information Leak", 2),
            },
            {
                "ip": "203.0.113.42",
                "cc": "SG",
                "cname": "Singapore",
                "city": "Singapore",
                "lat": 1.3521,
                "lon": 103.8198,
                "asn": 132203,
                "org": "Demo Asia Transit Ltd",
                "ports": [(443, "TCP"), (8443, "TCP"), (8080, "TCP")],
                "hits_15m": 5,
                "hits_1h": 6,
                "hits_24h": 11,
                "ids": ("ET EXPLOIT Possible HTTP Path Traversal Attempt", "Web Application Attack", 1),
            },
            {
                "ip": "192.0.2.88",
                "cc": "NL",
                "cname": "Netherlands",
                "city": "Amsterdam",
                "lat": 52.3676,
                "lon": 4.9041,
                "asn": 60781,
                "org": "Demo Hosting NL B.V.",
                "ports": [(3389, "TCP"), (5900, "TCP"), (445, "TCP")],
                "hits_15m": 4,
                "hits_1h": 5,
                "hits_24h": 8,
                "ids": None,
            },
            {
                "ip": "198.51.100.77",
                "cc": "JP",
                "cname": "Japan",
                "city": "Tokyo",
                "lat": 35.6762,
                "lon": 139.6503,
                "asn": 2516,
                "org": "Demo Broadband JP",
                "ports": [(23, "TCP"), (2323, "TCP")],
                "hits_15m": 3,
                "hits_1h": 3,
                "hits_24h": 5,
                "ids": ("ET POLICY Telnet Connection Attempt", "Misc activity", 3),
            },
            {
                "ip": "203.0.113.99",
                "cc": "BR",
                "cname": "Brazil",
                "city": "Sao Paulo",
                "lat": -23.5505,
                "lon": -46.6333,
                "asn": 28573,
                "org": "Demo Telecom BR",
                "ports": [(80, "TCP"), (443, "TCP")],
                "hits_15m": 2,
                "hits_1h": 2,
                "hits_24h": 3,
                "ids": None,
            },
            {
                "ip": "192.0.2.155",
                "cc": "KR",
                "cname": "South Korea",
                "city": "Seoul",
                "lat": 37.5665,
                "lon": 126.9780,
                "asn": 4766,
                "org": "Demo Networks KR",
                "ports": [(6379, "TCP"), (5432, "TCP")],
                "hits_15m": 2,
                "hits_1h": 2,
                "hits_24h": 2,
                "ids": None,
            },
            {
                "ip": "198.51.100.201",
                "cc": "AU",
                "cname": "Australia",
                "city": "Sydney",
                "lat": -33.8688,
                "lon": 151.2093,
                "asn": 1221,
                "org": "Demo Carrier AU",
                "ports": [(5060, "UDP")],
                "hits_15m": 2,
                "hits_1h": 1,
                "hits_24h": 1,
                "ids": None,
            },
            {
                "ip": "203.0.113.180",
                "cc": "GB",
                "cname": "United Kingdom",
                "city": "London",
                "lat": 51.5074,
                "lon": -0.1278,
                "asn": 5089,
                "org": "Demo ISP UK",
                "ports": [(443, "TCP")],
                "hits_15m": 2,
                "hits_1h": 0,
                "hits_24h": 1,
                "ids": None,
            },
            {
                "ip": "192.0.2.210",
                "cc": "FR",
                "cname": "France",
                "city": "Paris",
                "lat": 48.8566,
                "lon": 2.3522,
                "asn": 16276,
                "org": "Demo Cloud FR",
                "ports": [(22, "TCP"), (80, "TCP"), (443, "TCP"), (8080, "TCP"), (3306, "TCP")],
                "hits_15m": 4,
                "hits_1h": 6,
                "hits_24h": 9,
                "ids": ("ET DROP Dshield Block Listed Source", "Misc Attack", 2),
            },
            {
                "ip": "198.51.100.5",
                "cc": "CA",
                "cname": "Canada",
                "city": "Toronto",
                "lat": 43.6532,
                "lon": -79.3832,
                "asn": 577,
                "org": "Demo Fiber CA",
                "ports": [(123, "UDP")],
                "hits_15m": 1,
                "hits_1h": 1,
                "hits_24h": 1,
                "ids": None,
            },
        ]

        demo_events: list[dict[str, Any]] = []
        offset_step = 0

        def add_hit(actor: dict[str, Any], ts_epoch: int, idx: int, with_ids: bool) -> None:
            port, proto = actor["ports"][idx % len(actor["ports"])]
            ids = actor["ids"] if (with_ids and actor["ids"] is not None) else None
            demo_events.append(
                {
                    "ts": _iso_utc(ts_epoch),
                    "ts_epoch": ts_epoch,
                    "source": "suricata" if ids else "filterlog",
                    "src_ip": actor["ip"],
                    "dst_port": port,
                    "proto": proto,
                    "action": "alert" if ids else "block",
                    "interface": "igb0",
                    "ids_signature": ids[0] if ids else None,
                    "ids_category": ids[1] if ids else None,
                    "ids_severity": ids[2] if ids else None,
                    "country_code": actor["cc"],
                    "country_name": actor["cname"],
                    "city": actor["city"],
                    "lat": actor["lat"],
                    "lon": actor["lon"],
                    "asn": actor["asn"],
                    "as_org": actor["org"],
                }
            )

        for actor in actors:
            for i in range(actor["hits_15m"]):
                offset_step += 1
                age = 20 + ((offset_step * 31) % 850)
                add_hit(actor, now - age, i, with_ids=(i == 0))
            for i in range(actor["hits_1h"]):
                offset_step += 1
                age = 950 + ((offset_step * 97) % 2500)
                add_hit(actor, now - age, i + 1, with_ids=(i == 0 and actor["ids"] is not None))
            for i in range(actor["hits_24h"]):
                offset_step += 1
                age = 3800 + ((offset_step * 733) % 80000)
                add_hit(actor, now - age, i + 2, with_ids=False)

        res = self.ingest_events(demo_events, ignore_filter=ignore_filter, is_demo=True, now_epoch=now)
        return res["inserted"]
