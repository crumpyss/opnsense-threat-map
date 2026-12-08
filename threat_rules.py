"""Deterministic threat scoring rules and port service labels (no AI)."""

from __future__ import annotations

from typing import Iterable

PORT_SERVICES: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPC",
    123: "NTP",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    502: "Modbus",
    587: "Submission",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    1723: "PPTP",
    1883: "MQTT",
    2049: "NFS",
    2222: "SSH-Alt",
    2375: "Docker",
    2376: "Docker-TLS",
    3128: "Squid",
    3306: "MySQL",
    3389: "RDP",
    5060: "SIP",
    5432: "PostgreSQL",
    5555: "ADB",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM-TLS",
    6379: "Redis",
    6443: "K8s-API",
    7547: "TR-069",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8123: "HomeAssistant",
    8291: "Winbox",
    8443: "HTTPS-Alt",
    9000: "Portainer",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}

SENSITIVE_PORTS: frozenset[int] = frozenset(
    {
        22,
        23,
        135,
        139,
        445,
        1433,
        1521,
        2375,
        2376,
        3306,
        3389,
        5432,
        5555,
        5900,
        5985,
        5986,
        6379,
        6443,
        8291,
        9200,
        11211,
        27017,
    }
)

HIGH_RISK_IDS_KEYWORDS: tuple[str, ...] = (
    "exploit",
    "malware",
    "trojan",
    "ransomware",
    "shellcode",
    "sql injection",
    "sqli",
    "command injection",
    "rce",
    "cve-",
    "brute",
    "c2",
    "backdoor",
    "worm",
    "cobalt",
)


def port_label(port: int | None) -> str:
    """Return human-friendly service label for a port number."""
    if port is None or port <= 0:
        return "Other"
    service = PORT_SERVICES.get(int(port))
    return f"{port}/{service}" if service else str(port)


def port_service_name(port: int | None) -> str:
    """Return just the short service name for a port, or empty string."""
    if port is None or port <= 0:
        return ""
    return PORT_SERVICES.get(int(port), "")


def _has_high_risk_signature(signatures: Iterable[str]) -> bool:
    for sig in signatures:
        lower = (sig or "").lower()
        if any(kw in lower for kw in HIGH_RISK_IDS_KEYWORDS):
            return True
    return False


def evaluate_threat_level(
    *,
    hit_count_24h: int,
    distinct_ports_24h: int,
    ports: Iterable[int] = (),
    ids_alert_count: int = 0,
    min_ids_severity: int | None = None,
    ids_signatures: Iterable[str] = (),
) -> tuple[str, list[str]]:
    """Compute deterministic threat level (LOW, MEDIUM, HIGH) and human reasons.

    Rules (applied in priority order):
    - HIGH:
      * Suricata IDS alert with severity <= 2 or high-risk signature keyword
      * 20+ blocked hits in 24h
      * 5+ distinct targeted ports in 24h (multi-port scan)
      * 5+ blocked hits targeting at least one sensitive admin/DB port
    - MEDIUM:
      * Any Suricata IDS alert (severity 3 / informational)
      * 5-19 blocked hits in 24h
      * 2-4 distinct targeted ports in 24h
      * Any blocked hit targeting a sensitive admin/DB port (SSH, SMB, RDP, DBs, etc.)
    - LOW:
      * Infrequent (< 5 hits) single-port automated noise with no IDS alert
    """
    port_list = [int(p) for p in ports if p is not None and int(p) > 0]
    sensitive_hits = sorted({p for p in port_list if p in SENSITIVE_PORTS})
    sig_list = [s for s in ids_signatures if s]

    high_reasons: list[str] = []
    medium_reasons: list[str] = []

    if ids_alert_count > 0:
        if min_ids_severity is not None and min_ids_severity <= 2:
            high_reasons.append(f"Suricata IDS alert (severity {min_ids_severity})")
        elif _has_high_risk_signature(sig_list):
            high_reasons.append("High-risk IDS signature matched")
        else:
            medium_reasons.append(
                f"{ids_alert_count} Suricata IDS alert{'s' if ids_alert_count != 1 else ''}"
            )

    if hit_count_24h >= 20:
        high_reasons.append(f"{hit_count_24h} blocked hits in 24h (>= 20 threshold)")
    elif hit_count_24h >= 5:
        medium_reasons.append(f"{hit_count_24h} blocked hits in 24h (5-19 range)")

    if distinct_ports_24h >= 5:
        high_reasons.append(f"Scanned {distinct_ports_24h} distinct ports in 24h (>= 5)")
    elif distinct_ports_24h >= 2:
        medium_reasons.append(f"Probed {distinct_ports_24h} distinct ports in 24h")

    if sensitive_hits:
        sample = ", ".join(port_label(p) for p in sensitive_hits[:3])
        if hit_count_24h >= 5:
            high_reasons.append(f"Repeated hits on sensitive port(s): {sample}")
        else:
            medium_reasons.append(f"Targeted sensitive port(s): {sample}")

    if high_reasons:
        return "HIGH", high_reasons + medium_reasons
    if medium_reasons:
        return "MEDIUM", medium_reasons
    return "LOW", [
        f"Low-volume WAN noise ({hit_count_24h} blocked hit{'s' if hit_count_24h != 1 else ''} in 24h, no IDS alert)"
    ]
