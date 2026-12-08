/* OPNsense Live Threat Map Frontend (D3 v7 + TopoJSON v3) */

(function () {
  "use strict";

  const THREAT_COLORS = {
    HIGH: "#ff4d6d",
    MEDIUM: "#f59e0b",
    LOW: "#38bdf8",
  };

  const SPEEDS = [1, 2, 4];

  const state = {
    window: "1h",
    data: null,
    worldFeatures: null,
    projection: null,
    pathGen: null,
    playing: true,
    speedIdx: 0,
    replayIdx: 0,
    replayTimer: null,
    pollTimer: null,
  };

  const svg = d3.select("#world-map");
  const tooltipEl = document.getElementById("map-tooltip");
  const stageEl = document.getElementById("map-stage");

  function escHtml(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function threatColor(level) {
    return THREAT_COLORS[level] || THREAT_COLORS.LOW;
  }

  function threatPill(level) {
    const clean = level === "HIGH" || level === "MEDIUM" ? level : "LOW";
    return `<span class="pill pill-${clean.toLowerCase()}">${clean}</span>`;
  }

  function formatTime(isoStr) {
    if (!isoStr) return "--";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return escHtml(isoStr);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function showTooltip(html, clientX, clientY) {
    const rect = stageEl.getBoundingClientRect();
    tooltipEl.innerHTML = html;
    tooltipEl.classList.remove("hidden");
    const left = Math.min(rect.width - 240, Math.max(8, clientX - rect.left + 12));
    const top = Math.min(rect.height - 90, Math.max(8, clientY - rect.top - 12));
    tooltipEl.style.left = `${left}px`;
    tooltipEl.style.top = `${top}px`;
  }

  function hideTooltip() {
    tooltipEl.classList.add("hidden");
  }

  async function loadWorldGeometry() {
    if (state.worldFeatures) return state.worldFeatures;
    const resp = await fetch("/vendor/countries-110m.json");
    if (!resp.ok) throw new Error("Failed to load world map geometry");
    const topo = await resp.json();
    const fc = topojson.feature(topo, topo.objects.countries);
    // Exclude Antarctica (id 010) for cleaner threat map framing
    fc.features = fc.features.filter((f) => String(f.id) !== "010");
    state.worldFeatures = fc;
    state.projection = d3.geoNaturalEarth1().fitExtent(
      [
        [14, 14],
        [946, 456],
      ],
      fc
    );
    state.pathGen = d3.geoPath(state.projection);
    return fc;
  }

  function buildArcPath(srcXY, dstXY) {
    const dx = dstXY[0] - srcXY[0];
    const dy = dstXY[1] - srcXY[1];
    const dist = Math.hypot(dx, dy);
    const midX = (srcXY[0] + dstXY[0]) / 2;
    const midY = (srcXY[1] + dstXY[1]) / 2 - Math.min(130, dist * 0.28);
    return `M${srcXY[0].toFixed(1)},${srcXY[1].toFixed(1)} Q${midX.toFixed(1)},${midY.toFixed(1)} ${dstXY[0].toFixed(1)},${dstXY[1].toFixed(1)}`;
  }

  function renderBaseMap() {
    if (!state.worldFeatures || !state.data) return;
    svg.selectAll("*").remove();

    const graticule = d3.geoGraticule10();
    svg.append("path").datum(graticule).attr("class", "graticule").attr("d", state.pathGen);

    const countryHits = new Map();
    for (const c of state.data.stats.top_countries || []) {
      countryHits.set(c.country_name.toLowerCase(), c.hits);
    }

    svg
      .append("g")
      .attr("class", "countries-layer")
      .selectAll("path")
      .data(state.worldFeatures.features)
      .enter()
      .append("path")
      .attr("class", (d) => {
        const name = (d.properties && d.properties.name ? d.properties.name : "").toLowerCase();
        return countryHits.has(name) ? "country has-hits" : "country";
      })
      .attr("d", state.pathGen)
      .on("mousemove", (event, d) => {
        const name = (d.properties && d.properties.name) || "Unknown";
        const hits = countryHits.get(name.toLowerCase()) || 0;
        showTooltip(
          `<strong>${escHtml(name)}</strong><br/>Blocked hits (${escHtml(state.window)}): ${hits}`,
          event.clientX,
          event.clientY
        );
      })
      .on("mouseleave", hideTooltip);

    svg.append("g").attr("class", "ghost-arcs-layer");
    svg.append("g").attr("class", "active-arcs-layer");
    svg.append("g").attr("class", "dots-layer");
    svg.append("g").attr("class", "home-layer");

    const home = state.data.home;
    const homeXY = state.projection([home.lon, home.lat]);
    if (homeXY) {
      const homeLayer = svg.select(".home-layer");
      homeLayer
        .append("circle")
        .attr("class", "home-ring")
        .attr("cx", homeXY[0])
        .attr("cy", homeXY[1])
        .attr("r", 10);
      homeLayer
        .append("circle")
        .attr("class", "home-marker")
        .attr("cx", homeXY[0])
        .attr("cy", homeXY[1])
        .attr("r", 5.5)
        .on("mousemove", (event) => {
          showTooltip(`<strong>${escHtml(home.label)}</strong><br/>Protected WAN edge`, event.clientX, event.clientY);
        })
        .on("mouseleave", hideTooltip);
    }

    renderStaticPointsAndGhostArcs();
  }

  function renderStaticPointsAndGhostArcs() {
    if (!state.data || !state.projection) return;
    const homeXY = state.projection([state.data.home.lon, state.data.home.lat]);
    if (!homeXY) return;

    // Deduplicate source dots by IP so each attacker is cleanly clickable
    const byIp = new Map();
    for (const ev of state.data.live_events || []) {
      if (ev.lat == null || ev.lon == null) continue;
      if (!byIp.has(ev.src_ip)) {
        byIp.set(ev.src_ip, { ...ev, count: 1 });
      } else {
        byIp.get(ev.src_ip).count += 1;
      }
    }

    const actors = Array.from(byIp.values());
    const ghostLayer = svg.select(".ghost-arcs-layer");
    const dotsLayer = svg.select(".dots-layer");

    ghostLayer
      .selectAll("path")
      .data(actors)
      .enter()
      .append("path")
      .attr("class", "arc-ghost")
      .attr("stroke", (d) => threatColor(d.threat_level))
      .attr("d", (d) => {
        const xy = state.projection([d.lon, d.lat]);
        return xy ? buildArcPath(xy, homeXY) : "";
      });

    dotsLayer
      .selectAll("circle")
      .data(actors)
      .enter()
      .append("circle")
      .attr("class", "src-dot")
      .attr("cx", (d) => {
        const xy = state.projection([d.lon, d.lat]);
        return xy ? xy[0] : -50;
      })
      .attr("cy", (d) => {
        const xy = state.projection([d.lon, d.lat]);
        return xy ? xy[1] : -50;
      })
      .attr("r", (d) => Math.min(8, 3.6 + Math.sqrt(d.count)))
      .attr("fill", (d) => threatColor(d.threat_level))
      .on("mousemove", (event, d) => {
        showTooltip(
          `<strong class="mono">${escHtml(d.src_ip)}</strong> ${threatPill(d.threat_level)}<br/>` +
            `${escHtml(d.city)}, ${escHtml(d.country_name)}<br/>` +
            `${escHtml(d.as_org)}<br/>` +
            `15m hits: ${d.count} &bull; Port: ${escHtml(d.port_label)}`,
          event.clientX,
          event.clientY
        );
      })
      .on("mouseleave", hideTooltip)
      .on("click", (_, d) => openIpModal(d.src_ip));
  }

  function animateHit(ev) {
    if (!state.data || !state.projection) return;
    if (ev.lat == null || ev.lon == null) return;

    const srcXY = state.projection([ev.lon, ev.lat]);
    const homeXY = state.projection([state.data.home.lon, state.data.home.lat]);
    if (!srcXY || !homeXY) return;

    const color = threatColor(ev.threat_level);
    const speed = SPEEDS[state.speedIdx] || 1;
    const duration = Math.round(950 / speed);

    const activeLayer = svg.select(".active-arcs-layer");
    const arcPath = activeLayer
      .append("path")
      .attr("class", "arc-active")
      .attr("stroke", color)
      .attr("d", buildArcPath(srcXY, homeXY))
      .on("click", () => openIpModal(ev.src_ip));

    const totalLen = arcPath.node().getTotalLength();
    arcPath
      .attr("stroke-dasharray", `${totalLen} ${totalLen}`)
      .attr("stroke-dashoffset", totalLen)
      .transition()
      .duration(duration)
      .ease(d3.easeCubicOut)
      .attr("stroke-dashoffset", 0)
      .transition()
      .duration(Math.round(650 / speed))
      .style("opacity", 0)
      .remove();

    activeLayer
      .append("circle")
      .attr("class", "ripple-ring")
      .attr("cx", srcXY[0])
      .attr("cy", srcXY[1])
      .attr("r", 3)
      .attr("stroke", color)
      .transition()
      .duration(duration)
      .attr("r", 18)
      .style("opacity", 0)
      .remove();

    activeLayer
      .append("circle")
      .attr("class", "ripple-ring")
      .attr("cx", homeXY[0])
      .attr("cy", homeXY[1])
      .attr("r", 5)
      .attr("stroke", color)
      .transition()
      .delay(Math.round(duration * 0.55))
      .duration(Math.round(700 / speed))
      .attr("r", 22)
      .style("opacity", 0)
      .remove();

    const hud = document.getElementById("live-hud");
    const idsText = ev.ids_signature ? ` • IDS: ${ev.ids_signature}` : "";
    hud.textContent =
      `${formatTime(ev.ts)} • ${ev.src_ip} (${ev.city}, ${ev.country_code}) → ` +
      `${ev.port_label} ${ev.proto} [${ev.threat_level}]${idsText}`;
  }

  function scheduleNextReplayStep() {
    if (state.replayTimer) {
      clearTimeout(state.replayTimer);
      state.replayTimer = null;
    }
    if (!state.playing || !state.data) return;

    const events = state.data.live_events || [];
    if (!events.length) {
      document.getElementById("live-hud").textContent = "No blocked WAN/IDS hits in the last 15 minutes";
      return;
    }

    if (state.replayIdx >= events.length) {
      state.replayIdx = 0;
    }
    const ev = events[state.replayIdx];
    state.replayIdx += 1;
    animateHit(ev);

    const speed = SPEEDS[state.speedIdx] || 1;
    const interval = Math.max(160, Math.round(680 / speed));
    state.replayTimer = setTimeout(scheduleNextReplayStep, interval);
  }

  function renderStats() {
    if (!state.data) return;
    const { stats, home, demo_mode: demoMode, generated_at: generatedAt } = state.data;
    const summary = stats.summary;

    document.querySelectorAll(".win-label").forEach((el) => {
      el.textContent = state.window;
    });

    document.getElementById("kpi-total-hits").textContent = summary.total_hits.toLocaleString();
    document.getElementById("kpi-unique-ips").textContent = summary.unique_ips.toLocaleString();
    document.getElementById("kpi-ids-alerts").textContent = summary.ids_alerts.toLocaleString();
    document.getElementById("kpi-high").textContent = summary.threat_counts.HIGH;
    document.getElementById("kpi-medium").textContent = summary.threat_counts.MEDIUM;
    document.getElementById("kpi-low").textContent = summary.threat_counts.LOW;
    document.getElementById("home-label-legend").textContent = home.label;
    document.getElementById("demo-badge").classList.toggle("hidden", !demoMode);
    document.getElementById("status-footer").textContent = `Updated ${formatTime(generatedAt)} • Polling every 15s`;

    // Most Active IPs
    const ipsBody = document.getElementById("top-ips-body");
    const topIps = stats.top_ips || [];
    if (!topIps.length) {
      ipsBody.innerHTML = '<tr><td colspan="5" class="empty-state">No blocked IPs in this window.</td></tr>';
    } else {
      ipsBody.innerHTML = topIps
        .map((row) => {
          const portsHtml = (row.ports || [])
            .slice(0, 3)
            .map((p) => `<span class="port-chip">${escHtml(p.label)}</span>`)
            .join("");
          const idsTag = row.ids_alerts > 0 ? `<span class="sub-line accent-amber">IDS: ${row.ids_alerts}</span>` : "";
          return `
            <tr class="ip-row" data-ip="${escHtml(row.ip)}">
              <td><button class="ip-link" type="button" data-ip="${escHtml(row.ip)}">${escHtml(row.ip)}</button></td>
              <td>
                ${escHtml(row.city)}, ${escHtml(row.country_code)}
                <span class="sub-line">${escHtml(row.as_org)}</span>
              </td>
              <td>${portsHtml || '<span class="sub-line">--</span>'}</td>
              <td><strong>${row.hits}</strong>${idsTag}</td>
              <td>${threatPill(row.threat_level)}</td>
            </tr>
          `;
        })
        .join("");

      ipsBody.querySelectorAll(".ip-row").forEach((tr) => {
        tr.addEventListener("click", () => openIpModal(tr.dataset.ip));
      });
    }

    // Top Countries
    const countriesEl = document.getElementById("top-countries-list");
    const countries = stats.top_countries || [];
    if (!countries.length) {
      countriesEl.innerHTML = '<div class="empty-state">No country data yet.</div>';
    } else {
      const maxHits = Math.max(1, countries[0].hits);
      countriesEl.innerHTML = countries
        .map((c) => {
          const pct = Math.max(4, Math.round((c.hits / maxHits) * 100));
          return `
            <div class="bar-item">
              <div class="bar-meta">
                <span><strong>${escHtml(c.country_name)}</strong> (${escHtml(c.country_code)})</span>
                <span class="mono">${c.hits} hits &bull; ${c.unique_ips} IPs</span>
              </div>
              <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
            </div>
          `;
        })
        .join("");
    }

    // Most Targeted Ports
    const portsEl = document.getElementById("top-ports-list");
    const ports = stats.top_ports || [];
    if (!ports.length) {
      portsEl.innerHTML = '<div class="empty-state">No targeted port data yet.</div>';
    } else {
      const maxPortHits = Math.max(1, ports[0].hits);
      portsEl.innerHTML = ports
        .map((p) => {
          const pct = Math.max(4, Math.round((p.hits / maxPortHits) * 100));
          return `
            <div class="bar-item">
              <div class="bar-meta">
                <span class="mono"><strong>${p.port}/${escHtml(p.proto)}</strong> (${escHtml(p.service)})</span>
                <span class="mono">${p.hits} hits &bull; ${p.unique_ips} IPs</span>
              </div>
              <div class="bar-track"><div class="bar-fill ports" style="width:${pct}%"></div></div>
            </div>
          `;
        })
        .join("");
    }

    // Recent Feed
    const feedEl = document.getElementById("recent-feed-list");
    const feed = stats.recent_feed || [];
    if (!feed.length) {
      feedEl.innerHTML = '<div class="empty-state">No recent events in this window.</div>';
    } else {
      feedEl.innerHTML = feed
        .map((ev) => {
          const sig = ev.ids_signature ? `<span class="feed-sig">${escHtml(ev.ids_signature)}</span>` : "";
          return `
            <div class="feed-item" data-ip="${escHtml(ev.src_ip)}">
              <div class="feed-main">
                <span class="mono"><strong>${escHtml(ev.src_ip)}</strong></span>
                <span> &rarr; ${escHtml(ev.port_label)} ${escHtml(ev.proto)}</span>
                <span class="sub-line">${formatTime(ev.ts)} &bull; ${escHtml(ev.city)}, ${escHtml(ev.country_code)} &bull; ${escHtml(ev.source)}</span>
                ${sig}
              </div>
              ${threatPill(ev.threat_level)}
            </div>
          `;
        })
        .join("");

      feedEl.querySelectorAll(".feed-item").forEach((el) => {
        el.addEventListener("click", () => openIpModal(el.dataset.ip));
      });
    }
  }

  async function refreshData(resetReplay) {
    try {
      await loadWorldGeometry();
      const resp = await fetch(`/api/map?window=${encodeURIComponent(state.window)}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      state.data = await resp.json();
      if (resetReplay) state.replayIdx = 0;
      renderBaseMap();
      renderStats();
      scheduleNextReplayStep();
    } catch (err) {
      document.getElementById("live-hud").textContent = `Error loading map: ${err.message}`;
    }
  }

  async function openIpModal(ip) {
    const modal = document.getElementById("ip-modal");
    const titleEl = document.getElementById("ip-modal-title");
    const subEl = document.getElementById("ip-modal-sub");
    const bodyEl = document.getElementById("ip-modal-body");

    titleEl.textContent = ip;
    subEl.textContent = "Loading 24h details...";
    bodyEl.innerHTML = '<div class="empty-state">Fetching IP profile...</div>';
    modal.classList.remove("hidden");

    try {
      const resp = await fetch(`/api/ip/${encodeURIComponent(ip)}`);
      if (!resp.ok) throw new Error("No 24h history for this IP");
      const d = await resp.json();

      const asnText = d.asn ? `AS${d.asn} \u2022 ${d.as_org}` : d.as_org;
      subEl.textContent = `${d.city}, ${d.country_name} (${d.country_code}) \u2022 ${asnText}`;

      const portsHtml = (d.ports || [])
        .map((p) => `<span class="port-chip">${escHtml(p.label)} (${p.hits})</span>`)
        .join("");

      const idsHtml = (d.ids_signatures || []).length
        ? `<ul class="reasons-list">${d.ids_signatures
            .map(
              (s) =>
                `<li><strong>${escHtml(s.signature)}</strong> (${escHtml(s.category || "IDS")}, sev ${s.severity ?? "?"}, ${s.count}x)</li>`
            )
            .join("")}</ul>`
        : '<span class="sub-line">No Suricata IDS alerts triggered (firewall WAN block only).</span>';

      const reasonsHtml = (d.threat_reasons || [])
        .map((r) => `<li>${escHtml(r)}</li>`)
        .join("");

      bodyEl.innerHTML = `
        <div class="detail-actions">
          ${threatPill(d.threat_level)}
          <a class="abuse-btn" href="${escHtml(d.abuseipdb_url)}" target="_blank" rel="noopener noreferrer">
            Check on AbuseIPDB &#8599;
          </a>
          <button id="btn-hide-this-ip" class="ghost-btn" type="button">Hide IP (Own Traffic)</button>
        </div>

        <div class="detail-grid">
          <div class="detail-box">
            <label>City / Country</label>
            <strong>${escHtml(d.city)}, ${escHtml(d.country_name)} (${escHtml(d.country_code)})</strong>
          </div>
          <div class="detail-box">
            <label>Provider / ASN</label>
            <strong>${escHtml(asnText)}</strong>
          </div>
          <div class="detail-box">
            <label>Blocked Hits (15m / 1h / 24h)</label>
            <strong class="mono">${d.counts.last_15m} / ${d.counts.last_1h} / ${d.counts.last_24h}</strong>
          </div>
          <div class="detail-box">
            <label>Suricata IDS Alerts (24h)</label>
            <strong class="mono">${d.counts.ids_alerts_24h}</strong>
          </div>
        </div>

        <div class="detail-box">
          <label>Deterministic Threat Rule Factors</label>
          <ul class="reasons-list">${reasonsHtml}</ul>
        </div>

        <div class="detail-box">
          <label>Ports Targeted (24h)</label>
          <div>${portsHtml || '<span class="sub-line">None recorded</span>'}</div>
        </div>

        <div class="detail-box">
          <label>Suricata IDS Signatures</label>
          ${idsHtml}
        </div>
      `;

      document.getElementById("btn-hide-this-ip").addEventListener("click", async () => {
        await fetch("/api/ignores", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cidr: `${d.ip}/32`, label: "Hidden from IP inspector" }),
        });
        modal.classList.add("hidden");
        refreshData(true);
      });
    } catch (err) {
      subEl.textContent = "Unavailable";
      bodyEl.innerHTML = `<div class="error-text">${escHtml(err.message)}</div>`;
    }
  }

  async function loadIgnoresModal() {
    const modal = document.getElementById("ignores-modal");
    const listEl = document.getElementById("ignores-list");
    const errEl = document.getElementById("ignore-error");
    errEl.classList.add("hidden");
    modal.classList.remove("hidden");

    const resp = await fetch("/api/ignores");
    const data = await resp.json();
    document.getElementById("env-ignores-count").textContent = String(data.env_cidrs_count || 0);

    const items = data.custom_cidrs || [];
    if (!items.length) {
      listEl.innerHTML = '<div class="empty-state">No custom hidden CIDRs added in the UI yet.</div>';
      return;
    }

    listEl.innerHTML = items
      .map(
        (item) => `
        <div class="ignore-row">
          <div>
            <strong class="mono">${escHtml(item.cidr)}</strong>
            <span class="sub-line">${escHtml(item.label || "Hidden range")}</span>
          </div>
          <button class="ghost-btn btn-remove-ignore" data-cidr="${escHtml(item.cidr)}" type="button">Remove</button>
        </div>
      `
      )
      .join("");

    listEl.querySelectorAll(".btn-remove-ignore").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await fetch(`/api/ignores?cidr=${encodeURIComponent(btn.dataset.cidr)}`, {
          method: "DELETE",
        });
        await loadIgnoresModal();
        refreshData(true);
      });
    });
  }

  function wireControls() {
    document.querySelectorAll(".win-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".win-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.window = btn.dataset.window || "1h";
        refreshData(false);
      });
    });

    document.getElementById("btn-refresh").addEventListener("click", () => refreshData(false));
    document.getElementById("btn-ignores").addEventListener("click", loadIgnoresModal);

    document.getElementById("btn-play-pause").addEventListener("click", (e) => {
      state.playing = !state.playing;
      e.target.textContent = state.playing ? "Pause" : "Play";
      if (state.playing) {
        scheduleNextReplayStep();
      } else if (state.replayTimer) {
        clearTimeout(state.replayTimer);
        state.replayTimer = null;
      }
    });

    document.getElementById("btn-replay").addEventListener("click", () => {
      state.playing = true;
      state.replayIdx = 0;
      document.getElementById("btn-play-pause").textContent = "Pause";
      scheduleNextReplayStep();
    });

    document.getElementById("btn-speed").addEventListener("click", (e) => {
      state.speedIdx = (state.speedIdx + 1) % SPEEDS.length;
      e.target.textContent = `${SPEEDS[state.speedIdx]}x`;
    });

    document.getElementById("ignore-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const cidrInput = document.getElementById("ignore-cidr");
      const labelInput = document.getElementById("ignore-label");
      const errEl = document.getElementById("ignore-error");
      errEl.classList.add("hidden");

      const resp = await fetch("/api/ignores", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          cidr: cidrInput.value.trim(),
          label: labelInput.value.trim(),
        }),
      });

      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({ error: "Invalid CIDR" }));
        errEl.textContent = errData.error || "Invalid CIDR";
        errEl.classList.remove("hidden");
        return;
      }

      cidrInput.value = "";
      labelInput.value = "";
      await loadIgnoresModal();
      refreshData(true);
    });

    document.querySelectorAll("[data-close]").forEach((el) => {
      el.addEventListener("click", () => {
        document.getElementById(el.dataset.close).classList.add("hidden");
      });
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        document.getElementById("ip-modal").classList.add("hidden");
        document.getElementById("ignores-modal").classList.add("hidden");
      }
    });
  }

  wireControls();
  refreshData(true);
  state.pollTimer = setInterval(() => refreshData(false), 15000);
})();
