"""Pure-Python MMDB reader and 30-day cached DB-IP / MaxMind GeoIP resolver."""

from __future__ import annotations

import ipaddress
import mmap
import os
import struct
import threading
import time
from typing import Any

_METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"


class MmdbError(ValueError):
    """Raised when an MMDB file is malformed or unreadable."""


class MmdbReader:
    """Read-only, zero-dependency MaxMind DB (MMDB) reader backed by mmap."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._file = open(path, "rb")
        self._size = os.path.getsize(path)
        if self._size == 0:
            self._file.close()
            raise MmdbError(f"Empty MMDB file: {path}")
        self._buf: mmap.mmap | bytes = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)

        tail_start = max(0, self._size - 128 * 1024)
        marker_rel = self._buf.rfind(_METADATA_MARKER, tail_start)
        if marker_rel == -1:
            self.close()
            raise MmdbError(f"MMDB metadata marker not found in {path}")

        meta_start = marker_rel + len(_METADATA_MARKER)
        meta, _ = self._decode(meta_start, meta_start)
        if not isinstance(meta, dict):
            self.close()
            raise MmdbError(f"Invalid MMDB metadata in {path}")

        self.metadata: dict[str, Any] = meta
        self.node_count = int(meta["node_count"])
        self.record_size = int(meta["record_size"])
        self.ip_version = int(meta.get("ip_version", 6))
        if self.record_size not in (24, 28, 32):
            self.close()
            raise MmdbError(f"Unsupported MMDB record_size: {self.record_size}")

        self._node_bytes = self.record_size // 4
        self._tree_size = self.node_count * self._node_bytes
        self._data_start = self._tree_size + 16
        if self._data_start > meta_start:
            self.close()
            raise MmdbError(f"Corrupt MMDB tree size in {path}")

        self._ipv4_start_node = self._find_ipv4_start_node() if self.ip_version == 6 else 0

    def close(self) -> None:
        """Close the underlying mmap and file handle."""
        with self._lock:
            if isinstance(self._buf, mmap.mmap):
                try:
                    self._buf.close()
                except BufferError:
                    pass
                self._buf = b""
            if not self._file.closed:
                self._file.close()

    def _read_node(self, node_num: int, bit: int) -> int:
        offset = node_num * self._node_bytes
        buf = self._buf
        if self.record_size == 24:
            pos = offset + (3 if bit else 0)
            return int.from_bytes(buf[pos : pos + 3], "big")
        if self.record_size == 28:
            mid = buf[offset + 3]
            if bit == 0:
                return ((mid & 0xF0) << 20) | int.from_bytes(buf[offset : offset + 3], "big")
            return ((mid & 0x0F) << 24) | int.from_bytes(buf[offset + 4 : offset + 7], "big")
        pos = offset + (4 if bit else 0)
        return int.from_bytes(buf[pos : pos + 4], "big")

    def _find_ipv4_start_node(self) -> int:
        node = 0
        for _ in range(96):
            if node >= self.node_count:
                break
            node = self._read_node(node, 0)
        return node

    def _decode(self, offset: int, pointer_base: int) -> tuple[Any, int]:
        buf = self._buf
        ctrl = buf[offset]
        pos = offset + 1
        dtype = ctrl >> 5
        if dtype == 0:
            dtype = 7 + buf[pos]
            pos += 1

        if dtype == 1:  # pointer
            ptr_size = (ctrl >> 3) & 0x03
            prefix = ctrl & 0x07
            if ptr_size == 0:
                ptr = (prefix << 8) | buf[pos]
                pos += 1
            elif ptr_size == 1:
                ptr = ((prefix << 16) | int.from_bytes(buf[pos : pos + 2], "big")) + 2048
                pos += 2
            elif ptr_size == 2:
                ptr = ((prefix << 24) | int.from_bytes(buf[pos : pos + 3], "big")) + 526336
                pos += 3
            else:
                ptr = int.from_bytes(buf[pos : pos + 4], "big")
                pos += 4
            val, _ = self._decode(pointer_base + ptr, pointer_base)
            return val, pos

        size = ctrl & 0x1F
        if size == 29:
            size = 29 + buf[pos]
            pos += 1
        elif size == 30:
            size = 285 + int.from_bytes(buf[pos : pos + 2], "big")
            pos += 2
        elif size == 31:
            size = 65821 + int.from_bytes(buf[pos : pos + 3], "big")
            pos += 3

        if dtype == 2:  # utf8_string
            return bytes(buf[pos : pos + size]).decode("utf-8", errors="replace"), pos + size
        if dtype == 3:  # double
            return struct.unpack("!d", buf[pos : pos + 8])[0], pos + 8
        if dtype == 4:  # bytes
            return bytes(buf[pos : pos + size]), pos + size
        if dtype in (5, 6, 9, 10):  # uint16, uint32, uint64, uint128
            return int.from_bytes(buf[pos : pos + size], "big") if size else 0, pos + size
        if dtype == 7:  # map
            result: dict[str, Any] = {}
            for _ in range(size):
                key, pos = self._decode(pos, pointer_base)
                val, pos = self._decode(pos, pointer_base)
                result[str(key)] = val
            return result, pos
        if dtype == 8:  # int32
            return (
                int.from_bytes(buf[pos : pos + size], "big", signed=True) if size else 0,
                pos + size,
            )
        if dtype == 11:  # array
            items: list[Any] = []
            for _ in range(size):
                val, pos = self._decode(pos, pointer_base)
                items.append(val)
            return items, pos
        if dtype == 14:  # boolean
            return bool(size), pos
        if dtype == 15:  # float
            return struct.unpack("!f", buf[pos : pos + 4])[0], pos + 4
        if dtype == 12:  # data_cache_container (skip)
            return None, pos + size
        if dtype == 13:  # end_marker
            return None, pos

        raise MmdbError(f"Unsupported MMDB data type {dtype}")

    def lookup(self, ip_str: str) -> dict[str, Any] | None:
        """Look up an IPv4 or IPv6 address and return its decoded record dict."""
        addr = ipaddress.ip_address(ip_str)
        if addr.version == 6 and self.ip_version == 4:
            return None

        packed = addr.packed
        bit_count = len(packed) * 8

        with self._lock:
            if not self._buf:
                return None
            node = self._ipv4_start_node if (addr.version == 4 and self.ip_version == 6) else 0
            if node == self.node_count:
                return None
            if node > self.node_count:
                data_offset = (node - self.node_count) - 16
                val, _ = self._decode(self._data_start + data_offset, self._data_start)
                return val if isinstance(val, dict) else None

            for bit_idx in range(bit_count):
                byte_val = packed[bit_idx >> 3]
                bit = (byte_val >> (7 - (bit_idx & 7))) & 1
                node = self._read_node(node, bit)
                if node == self.node_count:
                    return None
                if node > self.node_count:
                    data_offset = (node - self.node_count) - 16
                    val, _ = self._decode(self._data_start + data_offset, self._data_start)
                    return val if isinstance(val, dict) else None
        return None


def _pick_name(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        return None
    names = obj.get("names")
    if isinstance(names, dict):
        return str(names.get("en") or next(iter(names.values()), "") or "") or None
    return None


def extract_geo_fields(city_rec: dict[str, Any] | None, asn_rec: dict[str, Any] | None) -> dict[str, Any]:
    """Extract standardized geo + ASN fields from DB-IP Lite or GeoLite2 records."""
    country_code = None
    country_name = None
    city = None
    lat = None
    lon = None
    asn = None
    as_org = None

    if isinstance(city_rec, dict):
        country = city_rec.get("country") or city_rec.get("registered_country")
        if isinstance(country, dict):
            cc = country.get("iso_code")
            country_code = str(cc).upper() if cc else None
            country_name = _pick_name(country)
        city = _pick_name(city_rec.get("city"))
        loc = city_rec.get("location")
        if isinstance(loc, dict):
            if loc.get("latitude") is not None and loc.get("longitude") is not None:
                lat = float(loc["latitude"])
                lon = float(loc["longitude"])

    if isinstance(asn_rec, dict):
        raw_asn = asn_rec.get("autonomous_system_number")
        if raw_asn is not None:
            asn = int(raw_asn)
        raw_org = asn_rec.get("autonomous_system_organization")
        if raw_org:
            as_org = str(raw_org)

    return {
        "country_code": country_code,
        "country_name": country_name,
        "city": city,
        "lat": lat,
        "lon": lon,
        "asn": asn,
        "as_org": as_org,
    }


class GeoResolver:
    """Resolves IPs using DB-IP City/ASN MMDB files backed by a 30-day SQLite cache."""

    def __init__(
        self,
        *,
        city_mmdb_path: str = "",
        asn_mmdb_path: str = "",
        cache_ttl_days: int = 30,
        db: Any = None,
    ) -> None:
        self.city_mmdb_path = city_mmdb_path
        self.asn_mmdb_path = asn_mmdb_path
        self.cache_ttl_seconds = max(1, int(cache_ttl_days)) * 86400
        self.db = db
        self._lock = threading.Lock()
        self._city_reader: MmdbReader | None = None
        self._asn_reader: MmdbReader | None = None
        self.reload()

    def reload(self) -> None:
        """Open or reload MMDB files if present on disk."""
        with self._lock:
            if self._city_reader is not None:
                self._city_reader.close()
                self._city_reader = None
            if self._asn_reader is not None:
                self._asn_reader.close()
                self._asn_reader = None

            if self.city_mmdb_path and os.path.isfile(self.city_mmdb_path):
                try:
                    self._city_reader = MmdbReader(self.city_mmdb_path)
                except (OSError, MmdbError):
                    self._city_reader = None
            if self.asn_mmdb_path and os.path.isfile(self.asn_mmdb_path):
                try:
                    self._asn_reader = MmdbReader(self.asn_mmdb_path)
                except (OSError, MmdbError):
                    self._asn_reader = None

    def close(self) -> None:
        """Close open MMDB readers."""
        with self._lock:
            if self._city_reader is not None:
                self._city_reader.close()
                self._city_reader = None
            if self._asn_reader is not None:
                self._asn_reader.close()
                self._asn_reader = None

    def status(self) -> dict[str, Any]:
        """Return whether City and ASN MMDB databases are loaded."""
        with self._lock:
            return {
                "city_mmdb_loaded": self._city_reader is not None,
                "asn_mmdb_loaded": self._asn_reader is not None,
                "city_mmdb_type": self._city_reader.metadata.get("database_type") if self._city_reader else None,
                "asn_mmdb_type": self._asn_reader.metadata.get("database_type") if self._asn_reader else None,
            }

    def resolve(self, ip_str: str, *, now_epoch: int | None = None) -> dict[str, Any]:
        """Return geo + ASN metadata for an IP, using the 30-day cache first."""
        now = int(now_epoch if now_epoch is not None else time.time())
        if self.db is not None:
            cached = self.db.get_cached_geo(ip_str, min_updated_epoch=now - self.cache_ttl_seconds)
            if cached is not None:
                return cached

        with self._lock:
            city_rec = self._city_reader.lookup(ip_str) if self._city_reader else None
            asn_rec = self._asn_reader.lookup(ip_str) if self._asn_reader else None

        geo = extract_geo_fields(city_rec, asn_rec)
        if self.db is not None and (self._city_reader is not None or self._asn_reader is not None):
            self.db.put_cached_geo(ip_str, geo, updated_epoch=now)
        return geo
