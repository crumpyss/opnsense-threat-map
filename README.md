# OPNsense Live Threat Map

A live world map of who is knocking on your firewall. It reads **OPNsense** WAN firewall blocks (`filterlog`)
and, if you run it, **Suricata** IDS alerts, then draws each attacker's location on a D3 world map with a
threat level, top lists and a click-for-details inspector.

![Threat map screenshot](docs/screenshot.png)

- **No dependencies:** Python 3.12+ standard library and SQLite. D3 and TopoJSON are bundled in
  `public/vendor/`, so the page loads nothing from the internet.
- **No API keys, no cloud, no AI.** Locations come from the free DB-IP Lite database, stored on your server.
- **Meant for your LAN only.** Don't expose it to the internet (see [Security](#security)).

## Features

- **World map with a 15-minute animated replay:** arcs from each source to your home marker, coloured by
  threat level, with play/pause and 1x/2x/4x speed.
- **15 min / 1 h / 24 h views:** most active IPs, top countries, most targeted ports (with service names)
  and a live stream of blocked traffic.
- **Click an IP:** city, country, provider/ASN, hit counts, targeted ports, Suricata signatures, the rule that
  set its threat level, and a link to its AbuseIPDB page.
- **Fixed threat rules** (`threat_rules.py`):
  - **HIGH:** Suricata severity 1-2 or a high-risk signature; or 20+ blocked hits in 24 h; or 5+ different
    ports; or 5+ hits on sensitive ports (22, 23, 445, 3389, 2375, 5432, 6379, ...).
  - **MEDIUM:** any other Suricata alert; or 5-19 hits in 24 h; or 2-4 ports; or any hit on a sensitive port.
  - **LOW:** a few hits on one ordinary port, no IDS alert.
- **Hide your own traffic:** private ranges, loopback, link-local and CGNAT/Tailscale (`100.64.0.0/10`) are
  always hidden. Add your own IPs (VPN exits, other sites) in `.env` or with the **Hide IP** button.
- **Keeps 30 days** of history in SQLite and caches each IP's location for 30 days.

## How it works

```
OPNsense ──UDP syslog──▶ server.py (built-in listener) ──▶ SQLite ──▶ web page on :8087
                └──or──▶ scripts/syslog_relay.py ──HTTP POST /api/ingest──▶ server.py
```

The simplest setup is OPNsense sending syslog straight to the threat map's built-in UDP listener.

## Install (Debian / Ubuntu, e.g. a small Proxmox LXC)

1. **Get the code and make a service user:**

   ```bash
   sudo apt install -y python3 git
   sudo git clone https://github.com/YOUR-USER/opnsense-threat-map.git /opt/threat-map
   sudo useradd --system --home /opt/threat-map --shell /usr/sbin/nologin threatmap
   sudo mkdir -p /opt/threat-map/data
   ```

2. **Configure it:**

   ```bash
   sudo cp /opt/threat-map/.env.example /opt/threat-map/.env
   sudo nano /opt/threat-map/.env
   ```

   Set at least:

   | Setting | What to put |
   |---|---|
   | `HOME_LAT`, `HOME_LON`, `HOME_LABEL` | Your nearest city's centre (not your street address) |
   | `WAN_INTERFACES` | Your OPNsense WAN interface name(s), e.g. `igb0` or `vtnet0` (Interfaces → Overview) |
   | `SYSLOG_UDP_PORT` | `5514` to receive syslog directly from OPNsense |
   | `INGEST_API_KEY` | A random secret: `openssl rand -hex 24` |
   | `IGNORE_CIDRS` | Your own public IPs to hide (VPN exits, other sites), comma-separated |
   | `SEED_DEMO` | `1` shows fake demo data on an empty database; set `0` once real data flows |

   ```bash
   sudo chmod 600 /opt/threat-map/.env
   sudo chown -R threatmap:threatmap /opt/threat-map
   ```

3. **Download the free location database** (DB-IP Lite, no key needed, updated monthly):

   ```bash
   sudo -u threatmap python3 /opt/threat-map/scripts/update_dbip.py --data-dir /opt/threat-map/data
   ```

4. **Run it as a service:**

   ```bash
   sudo cp /opt/threat-map/threat-map.service.example /etc/systemd/system/threat-map.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now threat-map
   ```

   Open `http://SERVER-IP:8087/`. With `SEED_DEMO=1` you'll see demo data straight away.

5. **Refresh the location database monthly** (`sudo crontab -u threatmap -e`):

   ```
   15 4 3 * * set -a; . /opt/threat-map/.env; set +a; python3 /opt/threat-map/scripts/update_dbip.py --data-dir /opt/threat-map/data --reload-url http://127.0.0.1:8087/api/geo/reload
   ```

## Point OPNsense at it

1. **Log the blocks.** Make sure the WAN block rules log: Firewall → Settings → Advanced → **Log packets
   blocked by the default rule** (on by default), and tick **Log** on any WAN block rules you made.
2. **Send them over syslog.** System → Settings → Logging → **Remote** tab → **+**:
   - **Transport:** UDP(4) · **Applications:** `filter (filterlog)`, plus `suricata` if you use it
   - **Levels:** leave empty (all) · **Hostname:** the threat map server's IP · **Port:** `5514`
   - **RFC5424:** on (either format works)
   - Save, then **Apply**.
3. **Suricata alerts (optional).** Services → Intrusion Detection → Administration: turn on **Enable eve
   syslog output**, then Apply. Alerts then show up as IDS hits and raise the threat level.

Within a minute, blocked connections should appear on the map. If nothing shows up, check
`journalctl -u threat-map -f` and that UDP 5514 is allowed from OPNsense to the server.

### Alternative: relay or n8n

If the map runs somewhere OPNsense can't send UDP to directly, run `scripts/syslog_relay.py` near the firewall.
It listens for syslog and POSTs batches to `/api/ingest` with your `INGEST_API_KEY`:

```bash
INGEST_API_KEY=... python3 scripts/syslog_relay.py --port 5514 \
  --target-url http://THREAT-MAP-HOST:8087/api/ingest
```

`n8n/threat-map-workflow.json` is an optional n8n workflow that receives the relay's batches on a webhook and
forwards them to `/api/ingest`. Set the `X-API-Key` header in the workflow to your key after importing it.

`POST /api/ingest` also accepts your own events: normalized JSON (`{"events": [...]}`), raw lines
(`{"lines": [...]}`) or `text/plain` syslog lines, with header `X-API-Key: <INGEST_API_KEY>`.

## Security

- **Keep it on your LAN.** The page has no login: anyone who can reach port 8087 can see your attack data and
  add hidden ranges. Don't port-forward it. For remote access use a VPN (WireGuard, Tailscale), or put it
  behind a reverse proxy with authentication.
- **Always set `INGEST_API_KEY`** unless it only listens on 127.0.0.1. Without it, anyone on the network can
  post fake events.
- **Only let OPNsense reach the syslog port.** The UDP listener accepts any sender.

## Development

```bash
python3 server.py                     # http://127.0.0.1:8087/ with demo data
python3 -m unittest -v test_threat_map.py
```

## Credits and licence

- IP geolocation by [DB-IP](https://db-ip.com) (DB-IP Lite, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)).
  The credit is shown in the page footer; keep it there.
- [D3](https://d3js.org) and [TopoJSON client](https://github.com/topojson/topojson-client) (ISC licence) and
  [world-atlas](https://github.com/topojson/world-atlas) map data (ISC, from Natural Earth), bundled in `public/vendor/`.
- Code: MIT licence, see [LICENSE](LICENSE).
