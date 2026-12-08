#!/usr/bin/env python3
"""Download and atomically refresh DB-IP City Lite and ASN Lite MMDB files (no API key)."""

from __future__ import annotations

import argparse
import gzip
import os
import shutil
import urllib.error
import urllib.request
from datetime import datetime, timezone

_MARKER = b"\xab\xcd\xefMaxMind.com"


def _month_candidates(now: datetime | None = None) -> list[str]:
    dt = now or datetime.now(timezone.utc)
    cur = dt.strftime("%Y-%m")
    if dt.month == 1:
        prev = f"{dt.year - 1}-12"
    else:
        prev = f"{dt.year}-{dt.month - 1:02d}"
    return [cur, prev]


def download_dbip(kind: str, dest_path: str, timeout: int = 120) -> str:
    """Download dbip-{city,asn}-lite MMDB, verify header marker, and move into place."""
    os.makedirs(os.path.dirname(os.path.abspath(dest_path)), exist_ok=True)
    tmp_gz = f"{dest_path}.gz.tmp"
    tmp_mmdb = f"{dest_path}.tmp"

    last_err: Exception | None = None
    for ym in _month_candidates():
        url = f"https://download.db-ip.com/free/dbip-{kind}-lite-{ym}.mmdb.gz"
        req = urllib.request.Request(url, headers={"User-Agent": "OPNsense-ThreatMap/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp, open(tmp_gz, "wb") as out:
                shutil.copyfileobj(resp, out)
            with gzip.open(tmp_gz, "rb") as gz_in, open(tmp_mmdb, "wb") as mmdb_out:
                shutil.copyfileobj(gz_in, mmdb_out)
            with open(tmp_mmdb, "rb") as chk:
                chk.seek(max(0, os.path.getsize(tmp_mmdb) - 128 * 1024))
                if _MARKER not in chk.read():
                    raise ValueError(f"Downloaded file for {kind} ({ym}) is not a valid MMDB")
            os.replace(tmp_mmdb, dest_path)
            return url
        except (urllib.error.URLError, OSError, ValueError, EOFError) as exc:
            last_err = exc
        finally:
            for leftover in (tmp_gz, tmp_mmdb):
                if os.path.exists(leftover):
                    try:
                        os.remove(leftover)
                    except OSError:
                        pass

    raise RuntimeError(f"Failed to download DB-IP {kind} Lite MMDB: {last_err}")


def trigger_reload(reload_url: str, api_key: str = "") -> None:
    """Notify running Threat Map server to reopen MMDB files."""
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(reload_url, data=b"{}", headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        resp.read()


def main() -> None:
    parser = argparse.ArgumentParser(description="Update DB-IP Lite City & ASN MMDB files")
    parser.add_argument("--data-dir", default="/opt/threat-map/data", help="Target directory for MMDBs")
    parser.add_argument("--reload-url", default="", help="Optional POST /api/geo/reload URL")
    parser.add_argument("--api-key", default=os.environ.get("INGEST_API_KEY", ""), help="Optional INGEST_API_KEY")
    args = parser.parse_args()

    for kind in ("city", "asn"):
        dest = os.path.join(args.data_dir, f"dbip-{kind}-lite.mmdb")
        src_url = download_dbip(kind, dest)
        print(f"Updated {dest} from {src_url}")

    if args.reload_url:
        trigger_reload(args.reload_url, args.api_key)
        print(f"Reloaded MMDBs via {args.reload_url}")


if __name__ == "__main__":
    main()
