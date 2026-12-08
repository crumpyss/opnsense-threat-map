"""Unit and integration tests for OPNsense Live Threat Map."""

from __future__ import annotations

import ipaddress
import json
import os
import struct
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

APP_DIR = os.path.dirname(os.path.abspath(__file__))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from db import ThreatMapDB  # noqa: E402
from filters import IgnoreFilter  # noqa: E402
from geoip import GeoResolver, MmdbReader  # noqa: E402
from parsers import parse_filterlog_line, parse_raw_line, parse_suricata_eve  # noqa: E402
from server import ThreatMapApp, ThreatMapServer  # noqa: E402
from threat_rules import evaluate_threat_level  # noqa: E402


def _encode_mmdb_value(val: object) -> bytes:
    """Minimal MMDB data encoder for building real binary MMDB test fixtures."""
    if isinstance(val, str):
        raw = val.encode("utf-8")
        return _ctrl(2, len(raw)) + raw
    if isinstance(val, float):
        return _ctrl(3, 8) + struct.pack("!d", val)
    if isinstance(val, int):
        if val == 0:
            return _ctrl(6, 0)
        length = (val.bit_length() + 7) // 8
        return _ctrl(6, length) + val.to_bytes(length, "big")
    if isinstance(val, dict):
        out = bytearray(_ctrl(7, len(val)))
        for k, v in val.items():
            out.extend(_encode_mmdb_value(str(k)))
            out.extend(_encode_mmdb_value(v))
        return bytes(out)
    raise TypeError(f"Unsupported test MMDB type: {type(val)}")


def _ctrl(dtype: int, size: int) -> bytes:
    if size < 29:
        return bytes([(dtype << 5) | size])
    if size < 285:
        return bytes([(dtype << 5) | 29, size - 29])
    raise ValueError("Size too large for test encoder")


def build_test_mmdb(path: str, entries: list[tuple[str, dict]]) -> None:
    """Build a valid IPv6 24-bit MMDB file containing the given CIDR -> dict entries."""
    # Simple binary trie where each node has [left, right], None = missing
    nodes: list[list[int | None]] = [[None, None]]
    data_blobs: list[bytes] = []
    data_offsets: dict[int, int] = {}
    cursor = 0

    for idx, (cidr, record) in enumerate(entries):
        blob = _encode_mmdb_value(record)
        data_offsets[idx] = cursor
        data_blobs.append(blob)
        cursor += len(blob)

        net = ipaddress.ip_network(cidr, strict=False)
        if net.version == 4:
            # IPv4 mapped into ::/96 in IPv6 MMDB tree
            bits = [0] * 96 + [
                (int(net.network_address) >> (31 - i)) & 1 for i in range(net.prefixlen)
            ]
        else:
            bits = [(int(net.network_address) >> (127 - i)) & 1 for i in range(net.prefixlen)]

        node = 0
        for bit in bits[:-1]:
            nxt = nodes[node][bit]
            if nxt is None or nxt < 0:
                nxt = len(nodes)
                nodes.append([None, None])
                nodes[node][bit] = nxt
            node = nxt
        nodes[node][bits[-1]] = -(idx + 1)  # negative encodes leaf record index

    node_count = len(nodes)
    tree_bytes = bytearray()
    for left, right in nodes:
        for child in (left, right):
            if child is None:
                val = node_count
            elif child < 0:
                rec_idx = (-child) - 1
                val = node_count + 16 + data_offsets[rec_idx]
            else:
                val = child
            tree_bytes.extend(val.to_bytes(3, "big"))

    meta = _encode_mmdb_value(
        {
            "node_count": node_count,
            "record_size": 24,
            "ip_version": 6,
            "database_type": "DBIP-Test-Lite",
            "build_epoch": 1764980000,
        }
    )

    with open(path, "wb") as fh:
        fh.write(tree_bytes)
        fh.write(b"\x00" * 16)
        fh.write(b"".join(data_blobs))
        fh.write(b"\xab\xcd\xefMaxMind.com")
        fh.write(meta)


class ThreatMapUnitTests(unittest.TestCase):
    def test_filterlog_ipv4_and_ipv6_parsing(self) -> None:
        v4_block = (
            "<134>1 2026-12-06T01:05:00Z opnsense filterlog 2410 - - "
            "10,,,1000,igb0,match,block,in,4,0x0,,55,12345,0,none,6,tcp,60,"
            "198.51.100.14,203.0.113.1,54321,22,0,S,12345,,64240,,mss"
        )
        ev = parse_filterlog_line(v4_block, wan_interfaces={"igb0"})
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev["source"], "filterlog")
        self.assertEqual(ev["src_ip"], "198.51.100.14")
        self.assertEqual(ev["dst_port"], 22)
        self.assertEqual(ev["proto"], "TCP")
        self.assertEqual(ev["interface"], "igb0")

        # Outbound or pass lines are ignored
        v4_pass = v4_block.replace(",block,in,", ",pass,in,")
        self.assertIsNone(parse_filterlog_line(v4_pass, wan_interfaces={"igb0"}))
        v4_out = v4_block.replace(",block,in,", ",block,out,")
        self.assertIsNone(parse_filterlog_line(v4_out, wan_interfaces={"igb0"}))
        # Non-WAN interface ignored when filter set
        self.assertIsNone(parse_filterlog_line(v4_block, wan_interfaces={"vtnet0"}))

        v6_block = (
            "Dec  6 01:06:00 opnsense filterlog[99]: "
            "12,,,1001,igb0,match,block,in,6,0x00,0x00000,64,udp,17,64,"
            "2001:db8::42,2001:db8::1,55555,5060,24"
        )
        ev6 = parse_filterlog_line(v6_block, wan_interfaces={"igb0"})
        self.assertIsNotNone(ev6)
        assert ev6 is not None
        self.assertEqual(ev6["src_ip"], "2001:db8::42")
        self.assertEqual(ev6["dst_port"], 5060)
        self.assertEqual(ev6["proto"], "UDP")

    def test_suricata_eve_parsing(self) -> None:
        line = (
            '2026-12-06T01:07:10Z suricata[4421]: {"timestamp":"2026-12-06T01:07:10.123456+0000",'
            '"event_type":"alert","in_iface":"igb0","src_ip":"203.0.113.42","src_port":40122,'
            '"dest_ip":"203.0.113.1","dest_port":443,"proto":"TCP",'
            '"alert":{"action":"allowed","gid":1,"signature_id":2024001,'
            '"signature":"ET EXPLOIT Apache Path Traversal","category":"Web Application Attack","severity":1}}'
        )
        ev = parse_raw_line(line, wan_interfaces={"igb0"})
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev["source"], "suricata")
        self.assertEqual(ev["src_ip"], "203.0.113.42")
        self.assertEqual(ev["dst_port"], 443)
        self.assertEqual(ev["ids_severity"], 1)
        self.assertIn("Path Traversal", ev["ids_signature"])

        # Non-alert EVE events should be skipped
        stats_line = json.dumps({"event_type": "stats", "src_ip": "203.0.113.42"})
        self.assertIsNone(parse_suricata_eve(stats_line))

    def test_deterministic_threat_rules(self) -> None:
        lvl_low, _ = evaluate_threat_level(hit_count_24h=2, distinct_ports_24h=1, ports=[80])
        self.assertEqual(lvl_low, "LOW")

        lvl_med_port, reasons_med = evaluate_threat_level(
            hit_count_24h=1, distinct_ports_24h=1, ports=[22]
        )
        self.assertEqual(lvl_med_port, "MEDIUM")
        self.assertTrue(any("22/SSH" in r for r in reasons_med))

        lvl_high_scan, _ = evaluate_threat_level(
            hit_count_24h=8, distinct_ports_24h=6, ports=[22, 23, 80, 443, 445, 3389]
        )
        self.assertEqual(lvl_high_scan, "HIGH")

        lvl_high_ids, _ = evaluate_threat_level(
            hit_count_24h=1,
            distinct_ports_24h=1,
            ports=[443],
            ids_alert_count=1,
            min_ids_severity=1,
            ids_signatures=["ET EXPLOIT Test"],
        )
        self.assertEqual(lvl_high_ids, "HIGH")

    def test_ignore_filter_hides_internal_and_custom(self) -> None:
        flt = IgnoreFilter(["198.51.100.10/32", "203.0.113.128/25"])
        self.assertTrue(flt.is_ignored("192.168.0.44"))
        self.assertTrue(flt.is_ignored("10.0.0.5"))
        self.assertTrue(flt.is_ignored("100.64.12.9"))  # Tailscale CGNAT
        self.assertTrue(flt.is_ignored("198.51.100.10"))  # Custom peer
        self.assertTrue(flt.is_ignored("203.0.113.200"))  # Custom /25 range
        self.assertFalse(flt.is_ignored("198.51.100.14"))
        self.assertFalse(flt.is_ignored("203.0.113.42"))

    def test_mmdb_reader_and_30_day_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            city_path = os.path.join(tmp, "city.mmdb")
            asn_path = os.path.join(tmp, "asn.mmdb")
            db_path = os.path.join(tmp, "threat.db")

            build_test_mmdb(
                city_path,
                [
                    (
                        "198.51.100.0/24",
                        {
                            "country": {"iso_code": "de", "names": {"en": "Germany"}},
                            "city": {"names": {"en": "Frankfurt"}},
                            "location": {"latitude": 50.1109, "longitude": 8.6821},
                        },
                    ),
                    (
                        "2001:db8::/32",
                        {
                            "country": {"iso_code": "jp", "names": {"en": "Japan"}},
                            "city": {"names": {"en": "Tokyo"}},
                            "location": {"latitude": 35.6762, "longitude": 139.6503},
                        },
                    ),
                ],
            )
            build_test_mmdb(
                asn_path,
                [
                    (
                        "198.51.100.0/24",
                        {
                            "autonomous_system_number": 24940,
                            "autonomous_system_organization": "Demo Cloud GmbH",
                        },
                    )
                ],
            )

            reader = MmdbReader(city_path)
            self.assertEqual(reader.lookup("198.51.100.55")["city"]["names"]["en"], "Frankfurt")
            self.assertEqual(reader.lookup("2001:db8::1")["country"]["iso_code"], "jp")
            self.assertIsNone(reader.lookup("203.0.113.5"))
            reader.close()

            db = ThreatMapDB(db_path)
            geo = GeoResolver(city_mmdb_path=city_path, asn_mmdb_path=asn_path, cache_ttl_days=30, db=db)
            now = 1764980000
            res = geo.resolve("198.51.100.55", now_epoch=now)
            self.assertEqual(res["country_code"], "DE")
            self.assertEqual(res["city"], "Frankfurt")
            self.assertEqual(res["asn"], 24940)
            self.assertEqual(res["as_org"], "Demo Cloud GmbH")
            self.assertAlmostEqual(res["lat"], 50.1109, places=3)

            # Remove MMDBs and confirm 30-day cache still serves within 29 days, expires at 31 days
            geo.close()
            os.remove(city_path)
            os.remove(asn_path)
            geo2 = GeoResolver(city_mmdb_path=city_path, asn_mmdb_path=asn_path, cache_ttl_days=30, db=db)
            cached = geo2.resolve("198.51.100.55", now_epoch=now + 29 * 86400)
            self.assertEqual(cached["city"], "Frankfurt")
            expired = geo2.resolve("198.51.100.55", now_epoch=now + 31 * 86400)
            self.assertIsNone(expired["city"])
            geo2.close()
            db.close()


class ThreatMapHttpTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.city_mmdb = os.path.join(self._tmp.name, "dbip-city-lite.mmdb")
        self.asn_mmdb = os.path.join(self._tmp.name, "dbip-asn-lite.mmdb")
        build_test_mmdb(
            self.city_mmdb,
            [
                (
                    "198.51.100.0/24",
                    {
                        "country": {"iso_code": "DE", "names": {"en": "Germany"}},
                        "city": {"names": {"en": "Frankfurt"}},
                        "location": {"latitude": 50.1109, "longitude": 8.6821},
                    },
                ),
                (
                    "203.0.113.0/24",
                    {
                        "country": {"iso_code": "SG", "names": {"en": "Singapore"}},
                        "city": {"names": {"en": "Singapore"}},
                        "location": {"latitude": 1.3521, "longitude": 103.8198},
                    },
                ),
            ],
        )
        build_test_mmdb(
            self.asn_mmdb,
            [
                (
                    "198.51.100.0/24",
                    {"autonomous_system_number": 24940, "autonomous_system_organization": "Demo Host DE"},
                ),
                (
                    "203.0.113.0/24",
                    {"autonomous_system_number": 132203, "autonomous_system_organization": "Demo SG Net"},
                ),
            ],
        )

        self.app = ThreatMapApp(
            {
                "data_dir": self._tmp.name,
                "city_mmdb": self.city_mmdb,
                "asn_mmdb": self.asn_mmdb,
                "ingest_api_key": "test-ingest-secret",
                "wan_interfaces": ["igb0"],
                "ignore_cidrs": ["198.51.100.250/32"],
                "seed_demo": True,
                "home_lat": 40.7128,
                "home_lon": -74.0060,
                "home_label": "Test Home",
            }
        )
        self.server = ThreatMapServer(("127.0.0.1", 0), self.app)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.app.close()
        self._tmp.cleanup()

    def _req(
        self, path: str, *, method: str = "GET", body: bytes | None = None, headers: dict | None = None
    ) -> tuple[int, dict | str]:
        req = urllib.request.Request(f"{self.base_url}{path}", data=body, headers=headers or {}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8")
                ctype = resp.headers.get("Content-Type", "")
                return resp.status, json.loads(raw) if "application/json" in ctype else raw
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8")
            return exc.code, json.loads(raw) if raw.startswith("{") else raw

    def test_static_assets_and_health(self) -> None:
        for asset in ("/", "/styles.css", "/app.js", "/vendor/d3.min.js", "/vendor/topojson-client.min.js", "/vendor/countries-110m.json"):
            status, body = self._req(asset)
            self.assertEqual(status, 200, f"Failed static asset {asset}")
            if isinstance(body, dict):
                self.assertIn("objects", body)
            else:
                self.assertGreater(len(body), 50)

        status, health = self._req("/api/health")
        self.assertEqual(status, 200)
        assert isinstance(health, dict)
        self.assertEqual(health["status"], "ok")
        self.assertTrue(health["demo_mode"])
        self.assertTrue(health["city_mmdb_loaded"])
        self.assertTrue(health["asn_mmdb_loaded"])

    def test_demo_map_and_ip_detail(self) -> None:
        status, payload = self._req("/api/map?window=24h")
        self.assertEqual(status, 200)
        assert isinstance(payload, dict)
        self.assertTrue(payload["demo_mode"])
        self.assertGreater(len(payload["live_events"]), 5)
        self.assertGreater(len(payload["stats"]["top_ips"]), 3)
        self.assertEqual(payload["attribution"]["url"], "https://db-ip.com")

        status_ip, detail = self._req("/api/ip/198.51.100.14")
        self.assertEqual(status_ip, 200)
        assert isinstance(detail, dict)
        self.assertEqual(detail["threat_level"], "HIGH")
        self.assertEqual(detail["abuseipdb_url"], "https://www.abuseipdb.com/check/198.51.100.14")
        self.assertGreater(len(detail["ids_signatures"]), 0)

    def test_ingest_auth_syslog_and_live_ignore_filtering(self) -> None:
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        raw_lines = "\n".join(
            [
                f"<134>1 {now_iso} opnsense filterlog 11 - - 10,,,1,igb0,match,block,in,4,0x0,,50,1,0,none,6,tcp,60,198.51.100.14,203.0.113.1,44444,22,0,S",
                f"<134>1 {now_iso} opnsense filterlog 11 - - 10,,,1,igb0,match,block,in,4,0x0,,50,2,0,none,6,tcp,60,198.51.100.250,203.0.113.1,44445,22,0,S",
                f"<134>1 {now_iso} opnsense filterlog 11 - - 10,,,1,igb0,match,block,in,4,0x0,,50,3,0,none,6,tcp,60,192.168.0.50,203.0.113.1,44446,22,0,S",
                json.dumps(
                    {
                        "timestamp": now_iso,
                        "event_type": "alert",
                        "in_iface": "igb0",
                        "src_ip": "203.0.113.42",
                        "dest_port": 443,
                        "proto": "TCP",
                        "alert": {
                            "action": "allowed",
                            "signature": "ET EXPLOIT Test Signature",
                            "category": "Web Application Attack",
                            "severity": 1,
                        },
                    }
                ),
            ]
        ).encode("utf-8")

        # Unauthorized without API key
        code_unauth, _ = self._req("/api/ingest", method="POST", body=raw_lines, headers={"Content-Type": "text/plain"})
        self.assertEqual(code_unauth, 401)

        # Authorized ingest: 2 real events inserted (198.51.100.250 & 192.168.0.50 ignored)
        code_ok, res = self._req(
            "/api/ingest",
            method="POST",
            body=raw_lines,
            headers={"Content-Type": "text/plain", "X-API-Key": "test-ingest-secret"},
        )
        self.assertEqual(code_ok, 200)
        assert isinstance(res, dict)
        self.assertEqual(res["inserted"], 2)
        self.assertEqual(res["ignored"], 2)

        # Demo rows should be cleared once real events arrive
        _, map_data = self._req("/api/map?window=1h")
        assert isinstance(map_data, dict)
        self.assertFalse(map_data["demo_mode"])
        ips = {item["ip"]: item for item in map_data["stats"]["top_ips"]}
        self.assertIn("198.51.100.14", ips)
        self.assertEqual(ips["198.51.100.14"]["city"], "Frankfurt")
        self.assertEqual(ips["198.51.100.14"]["asn"], 24940)
        self.assertIn("203.0.113.42", ips)
        self.assertEqual(ips["203.0.113.42"]["threat_level"], "HIGH")

        # Hiding 198.51.100.14 via /api/ignores removes it immediately from /api/map & /api/ip
        code_ign, _ = self._req(
            "/api/ignores",
            method="POST",
            body=json.dumps({"cidr": "198.51.100.14/32", "label": "Phone VPN"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code_ign, 201)

        _, map_after = self._req("/api/map?window=1h")
        assert isinstance(map_after, dict)
        ips_after = {item["ip"] for item in map_after["stats"]["top_ips"]}
        self.assertNotIn("198.51.100.14", ips_after)
        self.assertIn("203.0.113.42", ips_after)

        code_404, _ = self._req("/api/ip/198.51.100.14")
        self.assertEqual(code_404, 404)

        # Removing ignore CIDR restores visibility
        code_del, _ = self._req("/api/ignores?cidr=198.51.100.14/32", method="DELETE")
        self.assertEqual(code_del, 200)
        code_200, _ = self._req("/api/ip/198.51.100.14")
        self.assertEqual(code_200, 200)


if __name__ == "__main__":
    unittest.main()
