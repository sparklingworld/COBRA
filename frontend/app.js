const state = {
  devices: [],
  selectedId: null,
  latestLiveness: null,
  videoMode: null, // "file" | "webcam" | "demo"
  webcamStream: null,
};

const BASELINE_BANNERS = {
  "cam-blr-001": { product: "ds-2cd2042wd-i", server: "hikvision-webs", firmware: "v5.5.80", ports: [80, 554, 8000], resolution: "1080p", codec: "H.264" },
  "cam-blr-002": { product: "ds-2cd2143g2-i", server: "hikvision-webs", firmware: "v5.7.12", ports: [80, 443, 554], resolution: "1080p", codec: "H.264" },
  "cam-mum-001": { product: "ipc-hdw4431c-a", server: "lighttpd", firmware: "v2.622", ports: [80, 554, 37777], resolution: "720p", codec: "H.264" },
  "cam-mum-002": { product: "axis-p1448-le", server: "lighttpd", firmware: "v10.12.1", ports: [80, 443, 554], resolution: "1080p", codec: "H.265" },
  "cam-del-001": { product: "cp-unc-ta21l3", server: "goahead", firmware: "v2.4.1", ports: [80, 554, 8000], resolution: "1080p", codec: "H.264" },
  "cam-del-002": { product: "ds-2cd2042wd-i", server: "hikvision-webs", firmware: "v5.5.82", ports: [80, 554, 8000], resolution: "1080p", codec: "H.264" },
};

const GLOSSARY = [
  {
    term: "Public Camera Info (OSINT)",
    simple: "Looking up public information about a camera online (like its model, software, and owner) without ever connecting to or hacking the camera itself.",
    tech: "Research name: Passive OSINT from Shodan, NVD, CISA KEV, and WHOIS.",
  },
  {
    term: "Camera Health Score (Channel A)",
    simple: "A 0 to 100 score showing how safe the camera's settings are — password protection, software updates, known owner, and security flaws.",
    tech: "Research name: Channel A Cyber Posture (T_cve). No password caps the score at 49.",
  },
  {
    term: "Signal & Video Truth Score (Channel B)",
    simple: "Checks two things: did the camera's network details suddenly change (fake swap), and is the video actually moving and clear?",
    tech: "Research name: Channel B Signal Authenticity (s), combining Tier 1 and Tier 2.",
  },
  {
    term: "Network Nameplate Check (Tier 1 Drift)",
    simple: "Compares a camera's latest network details (brand, software, open ports, quality) against its older details to catch fake camera swaps.",
    tech: "Research name: Passive Banner Drift. One small update is allowed; changing 3+ fields triggers an alarm.",
  },
  {
    term: "Live Video Check (Tier 2 Liveness)",
    simple: "Watches real video frames from approved cameras to catch frozen loops, blurry/covered lenses, or dropped picture quality.",
    tech: "Research name: Frame Liveness L(t) from 0 (fake/frozen) to 1 (live & clear).",
  },
  {
    term: "Picture Fingerprint & Change Check (pHash)",
    simple: "Creates a small code for each video frame. If 25 frames in a row look the same, the system knows the video is stopped or looped.",
    tech: "Research name: 64-bit Perceptual Hash (pHash) and Hamming distance.",
  },
  {
    term: "Sharpness & Blur Check",
    simple: "Measures how crisp the edges in a video look. If someone covers or smears the lens, sharpness drops suddenly and gets flagged.",
    tech: "Research name: Laplacian Variance compared to a moving average (EWMA).",
  },
  {
    term: "Smart Safety Lock (Multiplicative Gate)",
    simple: "A strict rule: even if a camera has 100/100 software security, a fake or stopped video forces the final score down to 30 or lower.",
    tech: "Research name: Non-compensating Multiplicative Gate G(s) with cutoff 0.50–0.85.",
  },
  {
    term: "Known Software Flaws (CVE / KEV / EPSS)",
    simple: "Public lists that name known camera bugs, how serious they are, and whether hackers are actively attacking them right now.",
    tech: "Research name: NVD CVE/CWE classes, CVSS score, EPSS risk, and CISA KEV list.",
  },
  {
    term: "Camera Distance Check",
    simple: "Measures how many meters or kilometers apart two cameras are. Only nearby cameras can confirm seeing the same person.",
    tech: "Research name: Spatial corroboration radius using map GPS or local meter coordinates.",
  },
  {
    term: "Fake 'Clean Camera' Claim (Payload Spoofing)",
    simple: "When an attacker sends a fake alert claiming 'this camera is completely safe.' Our server ignores that claim and checks its own saved records.",
    tech: "Research name: Threat A4 mitigation using trusted database-only attributes.",
  },
  {
    term: "Re-sent Old Alert (Replay Attack)",
    simple: "When someone records a real alert from earlier and sends it again later. The server blocks repeated alerts and old timestamps.",
    tech: "Research name: HTTP 409 (5-minute duplicate check) and HTTP 400 (60-second time window).",
  },
  {
    term: "Alert Flooding (Rate Limit)",
    simple: "When a compromised camera sends too many alerts per minute to overwhelm operators. Extra alerts are automatically blocked.",
    tech: "Research name: HTTP 429 rate limit (maximum 10 alerts per camera per minute).",
  },
  {
    term: "Tamper-Proof Logbook (Merkle Ledger)",
    simple: "A locked digital diary where every decision is linked to the one before it. If anyone changes even one number in history, the lock breaks.",
    tech: "Research name: SHA-256 hash-chain ledger with special gate-trip records.",
  },
  {
    term: "Fake Group Agreement (Collusion Ring)",
    simple: "When several hacked cameras repeatedly vouch for each other's fake alerts to look trustworthy. Our graph detector spots the loop.",
    tech: "Research name: Velocity counter (>5/hr), cycle check (4+ cameras), and 2-layer GCN.",
  },
  {
    term: "Score Cooling & New Camera Guess",
    simple: "Old trust scores slowly fade over time (faster for risky cameras). Brand-new cameras start with a safe guess borrowed from similar models.",
    tech: "Research name: Adaptive Half-Life Decay (min 6h) and Cold-Start Prior [0.2, 0.8].",
  },
  {
    term: "See-Through Inspection Mirror",
    simple: "A clear glass window you drag over any video to see moving pixels and sharpness live, and test whether freezes or blur are caught.",
    tech: "Research name: Interactive Tier 2 pixel-diff and Laplacian overlay.",
  },
];

function apiHeaders() {
  return {
    "Content-Type": "application/json",
    "X-API-Key": document.getElementById("apiKeyInput").value,
  };
}

function renderGlossary(filter = "") {
  const grid = document.getElementById("glossaryGrid");
  const q = filter.trim().toLowerCase();
  const items = GLOSSARY.filter(
    (g) => !q || g.term.toLowerCase().includes(q) || g.simple.toLowerCase().includes(q) || g.tech.toLowerCase().includes(q)
  );
  grid.innerHTML = items
    .map(
      (g) => `
      <div class="glossary-item">
        <div class="glossary-term">${g.term}</div>
        <div class="glossary-simple">${g.simple}</div>
        <div class="glossary-tech">${g.tech}</div>
      </div>`
    )
    .join("");
}

document.getElementById("glossarySearch").addEventListener("input", (e) => renderGlossary(e.target.value));

function tierBadge(tier) {
  if (tier === "high") return '<span class="pill pill-ok">SAFE — Send Emergency Help</span>';
  if (tier === "medium") return '<span class="pill pill-warn">CHECK — Needs Human Review</span>';
  return '<span class="pill pill-danger">UNSAFE — Blocked (Log Only)</span>';
}

async function fetchDevices() {
  const res = await fetch("/api/devices");
  state.devices = await res.json();
  document.getElementById("topCamCount").textContent = `Cameras: ${state.devices.length}`;
  if (!state.selectedId && state.devices.length) {
    state.selectedId = state.devices[0].attributes.device_id;
  }
  renderDevices();
}

function renderDevices() {
  const list = document.getElementById("deviceList");
  const sel = document.getElementById("selectedDevice");
  const corrSel = document.getElementById("corrCameraSelect");
  const vidSel = document.getElementById("vidDeviceSelect");

  list.innerHTML = "";
  sel.innerHTML = "";
  corrSel.innerHTML = '<option value="">None (use count k only)</option>';
  vidSel.innerHTML = "";

  state.devices.forEach((item) => {
    const d = item.attributes;
    const b = item.latest_banner || {};
    const hist = item.banner_history || [];
    const drift = hist.length ? hist[0].drift : 0;

    const labelText = `${d.device_id} (${d.city || "OSINT"} • ${d.manufacturer || "Cam"})`;

    [sel, vidSel].forEach((dropdown) => {
      const opt = document.createElement("option");
      opt.value = d.device_id;
      opt.textContent = labelText + (dropdown === vidSel ? (d.authorized_stream ? " [Whitelisted]" : " [Not Whitelisted]") : "");
      if (d.device_id === state.selectedId) opt.selected = true;
      dropdown.appendChild(opt);
    });

    const corrOpt = document.createElement("option");
    corrOpt.value = d.device_id;
    corrOpt.textContent = labelText;
    corrSel.appendChild(corrOpt);

    const row = document.createElement("div");
    row.className = "device-item" + (d.device_id === state.selectedId ? " selected" : "");
    row.onclick = () => {
      state.selectedId = d.device_id;
      state.latestLiveness = null;
      document.getElementById("t2Result").textContent = "Tier 2 reset for selected camera (optional).";
      renderDevices();
    };
    row.innerHTML = `
      <div>
        <strong>${d.device_id}</strong> <span class="mono">${d.ip || ""}</span>
        <div class="device-meta">${d.city || "N/A"} • ${d.manufacturer || "Unknown"} • Auth: ${d.authenticated ? "Yes" : "No (U=49)"} • CVEs: ${d.cves.length} • Whitelist: ${d.authorized_stream ? "Yes" : "No"}</div>
        <div class="device-meta">Banner: ${b.product || "?"} / ${b.firmware || "?"} / ${b.resolution || "?"} / ${b.codec || "?"}</div>
      </div>
      <div>
        <span class="pill ${drift >= 0.5 ? "pill-danger" : drift > 0 ? "pill-warn" : "pill-tq"}">Drift ${drift.toFixed(2)}</span>
      </div>
    `;
    list.appendChild(row);
  });
}

async function checkHealth() {
  const res = await fetch("/api/health");
  const data = await res.json();
  const el = document.getElementById("ledgerStatus");
  if (data.ledger && data.ledger.valid) {
    el.className = "pill pill-ok";
    el.textContent = `Logbook: Safe (${data.ledger.count})`;
  } else {
    el.className = "pill pill-danger";
    el.textContent = "Logbook: Changed!";
  }
}

function drawGateChart(currentS = null, currentG = null) {
  const svg = document.getElementById("gateSvg");
  const W = 360, H = 220, padL = 44, padR = 16, padT = 18, padB = 34;
  const x = (s) => padL + s * (W - padL - padR);
  const y = (g) => H - padB - g * (H - padT - padB);
  const path = `M ${x(0)} ${y(0.3)} L ${x(0.5)} ${y(0.3)} L ${x(0.85)} ${y(1.0)} L ${x(1.0)} ${y(1.0)}`;
  let marker = "";
  if (currentS !== null && currentG !== null) {
    marker = `
      <circle cx="${x(currentS)}" cy="${y(currentG)}" r="5.5" fill="#fb7185" stroke="#ecfeff" stroke-width="1.5" />
      <text x="${Math.min(W - 95, x(currentS) + 8)}" y="${Math.max(16, y(currentG) - 8)}" fill="#fda4af" font-size="10">s=${currentS.toFixed(2)}, G=${currentG.toFixed(2)}</text>
    `;
  }
  svg.innerHTML = `
    <rect x="${x(0)}" y="${y(1)}" width="${x(0.5)-x(0)}" height="${y(0)-y(1)}" fill="rgba(251,113,133,0.12)" />
    <rect x="${x(0.5)}" y="${y(1)}" width="${x(0.85)-x(0.5)}" height="${y(0)-y(1)}" fill="rgba(251,191,36,0.09)" />
    <line x1="${x(0.5)}" y1="${y(0)}" x2="${x(0.5)}" y2="${y(1)}" stroke="#14b8a6" stroke-dasharray="3,3" />
    <line x1="${x(0.85)}" y1="${y(0)}" x2="${x(0.85)}" y2="${y(1)}" stroke="#14b8a6" stroke-dasharray="3,3" />
    <line x1="${padL}" y1="${y(0)}" x2="${W-padR}" y2="${y(0)}" stroke="#4b5563" />
    <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${y(0)}" stroke="#4b5563" />
    <path d="${path}" fill="none" stroke="#2dd4bf" stroke-width="2.6" />
    <text x="${x(0.25)}" y="30" fill="#fda4af" font-size="10" text-anchor="middle">Unsafe Lock (≤30)</text>
    <text x="${x(0.675)}" y="30" fill="#fde68a" font-size="10" text-anchor="middle">Check</text>
    <text x="${x(0.92)}" y="30" fill="#6ee7b7" font-size="9" text-anchor="middle">Safe</text>
    <text x="${x(0)}" y="${H-14}" fill="#9ea8af" font-size="10" text-anchor="middle">0</text>
    <text x="${x(0.5)}" y="${H-14}" fill="#9ea8af" font-size="10" text-anchor="middle">0.50</text>
    <text x="${x(0.85)}" y="${H-14}" fill="#9ea8af" font-size="10" text-anchor="middle">0.85</text>
    <text x="${x(1)}" y="${H-14}" fill="#9ea8af" font-size="10" text-anchor="middle">1.0</text>
    <text x="${padL-6}" y="${y(0.3)+3}" fill="#9ea8af" font-size="10" text-anchor="end">0.3</text>
    <text x="${padL-6}" y="${y(1.0)+3}" fill="#9ea8af" font-size="10" text-anchor="end">1.0</text>
    ${marker}
  `;
}

function drawDecisionMap(curDrift = null, curL = null) {
  const svg = document.getElementById("mapSvg");
  const W = 360, H = 220, padL = 44, padR = 16, padT = 18, padB = 34;
  const x = (d) => padL + d * (W - padL - padR);
  const y = (l) => H - padB - l * (H - padT - padB);
  function buildCurve(c) {
    const pts = [];
    for (let d = 0; d <= 1 - c + 0.001; d += 0.02) {
      const dd = Math.min(d, 1 - c);
      const l = Math.min(1, c / Math.max(1e-6, 1 - dd));
      pts.push(`${x(dd).toFixed(1)},${y(l).toFixed(1)}`);
    }
    return pts.join(" ");
  }
  let marker = "";
  if (curDrift !== null) {
    const lVal = curL !== null ? curL : 1.0;
    marker = `<circle cx="${x(curDrift)}" cy="${y(lVal)}" r="5.5" fill="#2dd4bf" stroke="#ecfeff" stroke-width="1.5" />`;
  }
  svg.innerHTML = `
    <rect x="${padL}" y="${padT}" width="${W-padL-padR}" height="${H-padT-padB}" fill="rgba(107,114,128,0.08)" />
    <polyline points="${buildCurve(0.50)}" fill="none" stroke="#fb7185" stroke-width="2" />
    <polyline points="${buildCurve(0.85)}" fill="none" stroke="#34d399" stroke-width="2" stroke-dasharray="4,3" />
    <line x1="${padL}" y1="${y(0)}" x2="${W-padR}" y2="${y(0)}" stroke="#4b5563" />
    <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${y(0)}" stroke="#4b5563" />
    <text x="${x(0.08)}" y="${y(0.92)}" fill="#6ee7b7" font-size="9">Safe Zone</text>
    <text x="${x(0.65)}" y="${y(0.25)}" fill="#fda4af" font-size="10">Unsafe Lock Zone</text>
    <text x="${x(0.5)}" y="${H-14}" fill="#9ea8af" font-size="10" text-anchor="middle">Network Change (0 → 1)</text>
    <text x="${padL-6}" y="${y(0)+3}" fill="#9ea8af" font-size="10" text-anchor="end">0</text>
    <text x="${padL-6}" y="${y(1)+3}" fill="#9ea8af" font-size="10" text-anchor="end">1</text>
    ${marker}
  `;
}

function renderCircularGauge(score) {
  const radius = 38;
  const circ = 2 * Math.PI * radius;
  const pct = Math.max(0, Math.min(100, score)) / 100;
  const offset = circ * (1 - pct);
  const color = score >= 80 ? "#34d399" : score >= 50 ? "#fbbf24" : "#fb7185";
  requestAnimationFrame(() => {
    const arc = document.getElementById("gaugeArcPath");
    if (arc) arc.style.strokeDashoffset = String(offset);
  });
  return `
    <svg width="96" height="96" viewBox="0 0 96 96">
      <circle cx="48" cy="48" r="${radius}" fill="none" stroke="#374151" stroke-width="8" />
      <circle id="gaugeArcPath" cx="48" cy="48" r="${radius}" fill="none" stroke="${color}" stroke-width="8"
        stroke-dasharray="${circ}" stroke-dashoffset="${circ}" stroke-linecap="round"
        style="transition: stroke-dashoffset 0.7s cubic-bezier(0.22, 1, 0.36, 1), stroke 0.3s ease;"
        transform="rotate(-90 48 48)" />
      <text x="48" y="53" text-anchor="middle" fill="#ecfeff" font-size="17" font-weight="800">${score.toFixed(0)}</text>
    </svg>
  `;
}

function renderDecision(dec, targetElId = "decisionCard") {
  const el = document.getElementById(targetElId);
  let distNote = "";
  if (dec.distance_analysis) {
    const da = dec.distance_analysis;
    distNote = da.distance_anomaly_flagged
      ? `<div class="pill pill-danger" style="margin-top:8px;">Too Far Away: ${da.implausible_corroborators.map((x) => x.device_id + " is " + x.distance_display + " away").join(", ")}</div>`
      : `<div class="pill pill-ok" style="margin-top:8px;">Distance OK: Nearby camera is close enough to confirm</div>`;
  }
  el.innerHTML = `
    <div class="gauge-wrap">
      ${renderCircularGauge(dec.t_final)}
      <div>
        <div style="margin-bottom:6px;"><strong>${dec.device_id}</strong></div>
        ${tierBadge(dec.tier)}
      </div>
    </div>
    <div class="metric-grid">
      <div class="metric-box"><div class="metric-label">Camera Health Score</div><div class="metric-val">${dec.t_cve.toFixed(1)} / 100</div></div>
      <div class="metric-box"><div class="metric-label">Final Safety Score</div><div class="metric-val">${dec.t_final.toFixed(1)} / 100</div></div>
      <div class="metric-box"><div class="metric-label">Network Change / Video Live</div><div class="metric-val">${(dec.drift * 100).toFixed(0)}% / ${dec.liveness !== null ? (dec.liveness * 100).toFixed(0) + "%" : "Skipped"}</div></div>
      <div class="metric-box"><div class="metric-label">Signal Trust → Lock Multiplier</div><div class="metric-val">${(dec.integrity_s * 100).toFixed(0)}% → ×${dec.gate_multiplier.toFixed(2)}</div></div>
    </div>
    <div class="mini-output">
      Safety Lock Triggered: <strong>${dec.gate_tripped ? "YES (Score Capped at 30)" : "No"}</strong> •
      Fake Group Activity: <strong>${dec.collusion_flagged ? "FOUND" : "None"}</strong>
    </div>
    ${distNote}
  `;
  drawGateChart(dec.integrity_s, dec.gate_multiplier);
  drawDecisionMap(dec.drift, dec.liveness);
  updateTopbarTelemetry(dec.t_final, dec.liveness);
}

// Tier 1 banner actions
async function updateBanner(payload) {
  const id = document.getElementById("selectedDevice").value;
  const res = await fetch(`/api/devices/${id}/banner`, {
    method: "POST",
    headers: apiHeaders(),
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok) return alert(data.detail || "Banner update failed");
  await fetchDevices();
}

document.getElementById("btnFirmBump").onclick = async () => {
  const id = document.getElementById("selectedDevice").value;
  const base = { ...(BASELINE_BANNERS[id] || { product: "cam", server: "webs", firmware: "v1.0", ports: [80, 554], resolution: "1080p", codec: "H.264" }) };
  base.firmware = base.firmware + "-sec1";
  await updateBanner(base);
};

document.getElementById("btnDecoySwap").onclick = async () => {
  await updateBanner({
    product: "ds-2cd2042wd-i",
    server: "micro_httpd",
    firmware: "v1.0",
    ports: [8080],
    resolution: "480p",
    codec: "H.264",
  });
};

document.getElementById("btnResetBanner").onclick = async () => {
  const id = document.getElementById("selectedDevice").value;
  const base = BASELINE_BANNERS[id];
  if (base) await updateBanner(base);
};

document.querySelectorAll(".t2-btn").forEach((btn) => {
  btn.onclick = async () => {
    const id = document.getElementById("selectedDevice").value;
    const mode = btn.getAttribute("data-t2");
    const res = await fetch(`/api/devices/${id}/tier2-simulate`, {
      method: "POST",
      headers: apiHeaders(),
      body: JSON.stringify({ mode, num_frames: 30 }),
    });
    const data = await res.json();
    const out = document.getElementById("t2Result");
    if (!res.ok) {
      state.latestLiveness = null;
      out.textContent = `Blocked (${res.status}): ${data.detail}`;
      return;
    }
    state.latestLiveness = data.final_liveness;
    const st = data.final_stats;
    out.textContent = `Mode=${mode}: L=${st.liveness.toFixed(2)} (freeze=${st.freeze_flag}, blur_q=${st.blur_score.toFixed(2)}, mismatch=${st.mismatch_flag})`;
  };
});

async function submitEvent(spoof = false) {
  const id = document.getElementById("selectedDevice").value;
  const k = parseInt(document.getElementById("corrCount").value || "0", 10);
  const corrCam = document.getElementById("corrCameraSelect").value;
  const body = {
    event_id: `evt-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
    device_id: id,
    event_type: document.getElementById("eventType").value,
    timestamp: new Date().toISOString(),
    corroboration_count: k,
    corroborating_devices: corrCam ? [corrCam] : [],
    liveness: state.latestLiveness,
    claimed_attributes: spoof ? { authenticated: true, cves: [], owner_known: true, stale_patch: false } : null,
  };
  const res = await fetch("/api/events/score", {
    method: "POST",
    headers: apiHeaders(),
    body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) return alert(`HTTP ${res.status}: ${data.detail}`);
  renderDecision(data);
  await checkHealth();
}

document.getElementById("btnScoreEvent").onclick = () => submitEvent(false);
document.getElementById("btnSpoofEvent").onclick = () => submitEvent(true);

// SECTION 3: CAMERA REGISTRATION & SECURITY CAMERA DISTANCE
document.getElementById("btnLiveOsint").onclick = async () => {
  const ip = document.getElementById("regIp").value.trim() || null;
  const cveId = document.getElementById("osintCve").value.trim() || null;
  const shodanKey = document.getElementById("osintShodanKey").value.trim() || null;
  const box = document.getElementById("osintResult");
  box.textContent = "Querying passive OSINT sources (WHOIS / NVD / EPSS / CISA KEV)…";

  const res = await fetch("/api/osint/enrich", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ip, cve_id: cveId, shodan_api_key: shodanKey }),
  });
  const data = await res.json();
  const parts = [];
  if (data.whois) {
    if (data.whois.owner_known) {
      document.getElementById("regOwner").value = data.whois.owner_type === "municipal" ? "municipal" : "corporate";
      parts.push(`WHOIS Owner: ${data.whois.owner_org} (${data.whois.owner_type})`);
    } else {
      parts.push(`WHOIS: ${data.whois.source}`);
    }
  }
  if (data.cve) {
    const c = data.cve;
    if (c.vuln_class === "auth_bypass" || c.vuln_class === "rce") document.getElementById("regCveClass").value = "rce";
    else if (c.vuln_class === "cmd_injection" || c.vuln_class === "memory_corruption") document.getElementById("regCveClass").value = "cmd_injection";
    else if (c.vuln_class === "xss") document.getElementById("regCveClass").value = "xss";
    parts.push(`${c.cve_id}: class=${c.vuln_class}, CVSS=${c.cvss}, EPSS=${c.epss}, KEV=${c.in_kev}`);
  }
  if (data.shodan && data.shodan.source === "shodan_live") {
    const sh = data.shodan;
    if (sh.city) document.getElementById("regCity").value = sh.city;
    if (sh.latitude != null) document.getElementById("regLat").value = sh.latitude;
    if (sh.longitude != null) document.getElementById("regLon").value = sh.longitude;
    if (sh.banner) {
      if (sh.banner.product) document.getElementById("regProduct").value = sh.banner.product;
      if (sh.banner.server) document.getElementById("regServer").value = sh.banner.server;
      if (sh.banner.ports && sh.banner.ports.length) document.getElementById("regPorts").value = sh.banner.ports.join(", ");
    }
    parts.push(`Shodan Live: ${sh.city || ""} ports=${(sh.banner?.ports || []).join(",")}`);
  }
  box.textContent = parts.join(" | ") || "No lookup inputs provided.";
};

document.getElementById("registerForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const cveClass = document.getElementById("regCveClass").value;
  const cves = [];
  if (cveClass === "xss") {
    cves.push({ cve_id: "CVE-2024-1001", cwe_id: "CWE-79", vuln_class: "xss", cvss: 6.1, epss: 0.15, in_kev: false });
  } else if (cveClass === "cmd_injection") {
    cves.push({ cve_id: "CVE-2024-2002", cwe_id: "CWE-78", vuln_class: "cmd_injection", cvss: 8.8, epss: 0.65, in_kev: false });
  } else if (cveClass === "rce") {
    cves.push({ cve_id: "CVE-2024-9009", cwe_id: "CWE-94", vuln_class: "rce", cvss: 9.8, epss: 0.94, in_kev: true });
  }

  const ownerSel = document.getElementById("regOwner").value;
  const ports = document.getElementById("regPorts").value.split(",").map((x) => parseInt(x.trim(), 10)).filter((x) => !isNaN(x));

  const payload = {
    device_id: document.getElementById("regId").value.trim(),
    ip: document.getElementById("regIp").value.trim() || null,
    city: document.getElementById("regCity").value.trim() || null,
    manufacturer: document.getElementById("regMfr").value.trim() || null,
    authenticated: document.getElementById("regAuth").value === "true",
    owner_known: ownerSel !== "unknown",
    owner_type: ownerSel,
    patch_age_days: parseInt(document.getElementById("regPatchDays").value || "0", 10),
    latency_ms: parseFloat(document.getElementById("regLatency").value || "40"),
    cves,
    authorized_stream: document.getElementById("regWhitelist").value === "true",
    declared_resolution: document.getElementById("regRes").value,
    latitude: parseFloat(document.getElementById("regLat").value),
    longitude: parseFloat(document.getElementById("regLon").value),
    corroboration_radius_m: parseFloat(document.getElementById("regRadius").value || "250"),
    banner: {
      product: document.getElementById("regProduct").value.trim(),
      server: document.getElementById("regServer").value.trim(),
      firmware: document.getElementById("regFirmware").value.trim(),
      ports,
      resolution: document.getElementById("regRes").value,
      codec: document.getElementById("regCodec").value.trim(),
    },
  };

  const res = await fetch("/api/devices/register", {
    method: "POST",
    headers: apiHeaders(),
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  const box = document.getElementById("regStatus");
  if (!res.ok) {
    box.textContent = `Registration error (${res.status}): ${data.detail}`;
    return;
  }
  state.selectedId = data.device.device_id;
  box.innerHTML = `Saved <strong>${data.device.device_id}</strong> • Starting Camera Health = <strong>${data.initial_t_cve}/100</strong> • Nearby cameras within ${data.distances.corroboration_radius_m} m: <strong>${data.distances.plausible_neighbor_count}</strong>`;
  await fetchDevices();
  await loadDistanceMatrix();
});

async function loadDistanceMatrix() {
  const radius = parseFloat(document.getElementById("distRadiusInput").value || "250");
  const res = await fetch(`/api/distances/matrix?radius_m=${radius}`);
  const data = await res.json();

  const tbody = document.getElementById("distanceTableBody");
  tbody.innerHTML = data.pairs
    .map(
      (p) => `
      <tr>
        <td><strong>${p.camera_a}</strong> <span class="hint">(${p.city_a || ""})</span></td>
        <td><strong>${p.camera_b}</strong> <span class="hint">(${p.city_b || ""})</span></td>
        <td class="mono">${p.distance_display}</td>
        <td>${p.within_range ? '<span class="pill pill-ok">Close Enough (Yes)</span>' : '<span class="pill pill-danger">Too Far Away (No)</span>'}</td>
      </tr>`
    )
    .join("");

  drawDistanceMap(data.devices, data.pairs);
}

function drawDistanceMap(devices, pairs) {
  const svg = document.getElementById("distanceMapSvg");
  const W = 500, H = 250, pad = 34;
  const validDevs = devices.filter((d) => d.latitude !== null && d.longitude !== null);
  if (!validDevs.length) {
    svg.innerHTML = `<text x="250" y="125" fill="#94b2b5" text-anchor="middle">No GPS coordinates registered yet.</text>`;
    return;
  }
  const lons = validDevs.map((d) => d.longitude);
  const lats = validDevs.map((d) => d.latitude);
  const minLon = Math.min(...lons), maxLon = Math.max(...lons);
  const minLat = Math.min(...lats), maxLat = Math.max(...lats);
  const spanLon = Math.max(0.002, maxLon - minLon);
  const spanLat = Math.max(0.002, maxLat - minLat);

  const pos = {};
  validDevs.forEach((d) => {
    const px = pad + ((d.longitude - minLon) / spanLon) * (W - 2 * pad);
    const py = H - pad - ((d.latitude - minLat) / spanLat) * (H - 2 * pad);
    pos[d.device_id] = { px, py };
  });

  const lines = pairs
    .filter((p) => pos[p.camera_a] && pos[p.camera_b])
    .map((p) => {
      const a = pos[p.camera_a], b = pos[p.camera_b];
      const mx = (a.px + b.px) / 2, my = (a.py + b.py) / 2;
      const stroke = p.within_range ? "#2dd4bf" : "rgba(251,113,133,0.28)";
      const dash = p.within_range ? "" : 'stroke-dasharray="4,4"';
      return `
        <line x1="${a.px}" y1="${a.py}" x2="${b.px}" y2="${b.py}" stroke="${stroke}" stroke-width="${p.within_range ? 2.2 : 1}" ${dash} />
        ${p.within_range ? `<text x="${mx}" y="${my - 4}" fill="#99f6e4" font-size="9" text-anchor="middle">${p.distance_display}</text>` : ""}
      `;
    })
    .join("");

  const nodes = validDevs
    .map((d) => {
      const { px, py } = pos[d.device_id];
      const fill = d.authenticated ? "#14b8a6" : "#fb7185";
      return `
        <circle cx="${px}" cy="${py}" r="14" fill="rgba(20,184,166,0.12)" stroke="${fill}" stroke-dasharray="2,2" />
        <polygon points="${px},${py-6} ${px+6},${py} ${px},${py+6} ${px-6},${py}" fill="${fill}" stroke="#ecfeff" stroke-width="1" />
        <text x="${px}" y="${py + 22}" fill="#ecfeff" font-size="9" text-anchor="middle">${d.device_id}</text>
      `;
    })
    .join("");

  svg.innerHTML = `${lines}${nodes}`;
}

document.getElementById("btnRefreshDistances").onclick = loadDistanceMatrix;

// SECTION 4: REAL VIDEO ANALYSIS STUDIO
const videoEl = document.getElementById("videoPreview");
const vidCanvas = document.getElementById("videoCanvas");
const vidCtx = vidCanvas.getContext("2d", { willReadFrequently: true });
const ovCanvas = document.getElementById("videoOverlay");
const ovCtx = ovCanvas.getContext("2d");

const RESTRICTED_ZONE = { x: 0.55, y: 0.25, w: 0.38, h: 0.65 }; // Normalized ROI

function drawRestrictedZoneOverlay(bbox = null, statusLabel = "") {
  ovCtx.clearRect(0, 0, ovCanvas.width, ovCanvas.height);
  const zx = RESTRICTED_ZONE.x * ovCanvas.width;
  const zy = RESTRICTED_ZONE.y * ovCanvas.height;
  const zw = RESTRICTED_ZONE.w * ovCanvas.width;
  const zh = RESTRICTED_ZONE.h * ovCanvas.height;

  ovCtx.strokeStyle = "#fbbf24";
  ovCtx.lineWidth = 2;
  ovCtx.setLineDash([6, 4]);
  ovCtx.strokeRect(zx, zy, zw, zh);
  ovCtx.setLineDash([]);
  ovCtx.fillStyle = "rgba(251, 191, 36, 0.10)";
  ovCtx.fillRect(zx, zy, zw, zh);
  ovCtx.fillStyle = "#fde68a";
  ovCtx.font = "bold 11px Consolas, monospace";
  ovCtx.fillText("RESTRICTED PERIMETER ZONE", zx + 6, zy + 15);

  if (bbox) {
    ovCtx.strokeStyle = "#2dd4bf";
    ovCtx.lineWidth = 2.5;
    ovCtx.strokeRect(bbox.x, bbox.y, bbox.w, bbox.h);
    ovCtx.fillStyle = "#2dd4bf";
    ovCtx.fillText(statusLabel || "MOTION TRACK #1", bbox.x, Math.max(14, bbox.y - 5));
  }
}

function stopActiveVideoStreams() {
  if (state.webcamStream) {
    state.webcamStream.getTracks().forEach((t) => t.stop());
    state.webcamStream = null;
  }
}

document.getElementById("videoFileInput").addEventListener("change", (e) => {
  const file = e.target.files[0];
  if (!file) return;
  stopActiveVideoStreams();
  state.videoMode = "file";
  videoEl.srcObject = null;
  videoEl.src = URL.createObjectURL(file);
  videoEl.style.display = "block";
  vidCanvas.style.display = "none";
  videoEl.onloadeddata = () => {
    videoEl.play().catch(() => {});
    drawRestrictedZoneOverlay();
  };
  resetMirrorSessionUI(false);
  document.getElementById("videoProgress").textContent = `Loaded video file: ${file.name}. Click "Check Full Video Safety" or "Start Live Mirror Check".`;
});

document.getElementById("btnUseWebcam").onclick = async () => {
  try {
    stopActiveVideoStreams();
    const stream = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
    state.webcamStream = stream;
    state.videoMode = "webcam";
    videoEl.srcObject = stream;
    videoEl.style.display = "block";
    vidCanvas.style.display = "none";
    await videoEl.play();
    drawRestrictedZoneOverlay();
    resetMirrorSessionUI(false);
    document.getElementById("videoProgress").textContent = "Live webcam active. Drag the See-Through Mirror or click \"Start Live Mirror Check\".";
  } catch (err) {
    alert("Webcam unavailable or permission denied: " + err.message);
  }
};

document.getElementById("btnShareScreen").onclick = async () => {
  try {
    stopActiveVideoStreams();
    const stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
    state.webcamStream = stream;
    state.videoMode = "screen";
    videoEl.srcObject = stream;
    videoEl.style.display = "block";
    vidCanvas.style.display = "none";
    await videoEl.play();
    drawRestrictedZoneOverlay();
    resetMirrorSessionUI(false);
    document.getElementById("videoProgress").textContent = "Tab / Screen shared (e.g., YouTube). Drag the See-Through Mirror over the shared video and click \"Start Live Mirror Check\"!";
  } catch (err) {
    alert("Screen / tab share cancelled or unavailable: " + err.message);
  }
};

document.getElementById("btnGenTestVideo").onclick = () => {
  stopActiveVideoStreams();
  state.videoMode = "demo";
  videoEl.style.display = "none";
  vidCanvas.style.display = "block";
  drawDemoSceneFrame(0);
  resetMirrorSessionUI(false);
  document.getElementById("videoProgress").textContent = "Loaded built-in moving person scene. Click \"Check Full Video Safety\" or \"Start Live Mirror Check\".";
};

function drawDemoSceneFrame(step) {
  const w = vidCanvas.width, h = vidCanvas.height;
  vidCtx.fillStyle = "#081417";
  vidCtx.fillRect(0, 0, w, h);
  // Textured background grid + reference markers so Laplacian sharpness is realistic
  vidCtx.strokeStyle = "#164247";
  vidCtx.lineWidth = 1;
  for (let gx = 0; gx < w; gx += 20) {
    vidCtx.beginPath(); vidCtx.moveTo(gx, 0); vidCtx.lineTo(gx, h); vidCtx.stroke();
  }
  for (let gy = 0; gy < h; gy += 20) {
    vidCtx.beginPath(); vidCtx.moveTo(0, gy); vidCtx.lineTo(w, gy); vidCtx.stroke();
  }
  vidCtx.fillStyle = "#5eead4";
  vidCtx.font = "bold 11px Consolas, monospace";
  vidCtx.fillText(`CAM SAMPLE • FRAME #${String(step).padStart(3, "0")}`, 12, 20);

  // Moving person walking across frame into restricted zone
  const px = 36 + ((step * 13) % (w - 86));
  const py = 112 + Math.sin(step * 0.45) * 10;
  vidCtx.fillStyle = "#2dd4bf";
  vidCtx.beginPath(); vidCtx.arc(px + 16, py, 11, 0, Math.PI * 2); vidCtx.fill();
  vidCtx.fillStyle = "#ccfbf1";
  vidCtx.fillRect(px + 6, py + 13, 20, 44);
  vidCtx.fillRect(px + 2, py + 57, 10, 26);
  vidCtx.fillRect(px + 18, py + 57, 10, 26);
  const bbox = { x: px, y: py - 14, w: 34, h: 102 };
  const inZone = px + 16 >= RESTRICTED_ZONE.x * w;
  drawRestrictedZoneOverlay(bbox, inZone ? "PERIMETER BREACH!" : "TRACK #1 (MOVING)");
  return { bbox, inZone };
}

function boxBlurGrayMatrix(gray, passes = 3) {
  const h = gray.length;
  const w = h > 0 ? gray[0].length : 0;
  let curr = gray.map((r) => r.slice());
  for (let p = 0; p < passes; p++) {
    const next = Array.from({ length: h }, () => new Array(w).fill(0));
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        let sum = 0, cnt = 0;
        for (let dy = -1; dy <= 1; dy++) {
          const yy = y + dy;
          if (yy < 0 || yy >= h) continue;
          for (let dx = -1; dx <= 1; dx++) {
            const xx = x + dx;
            if (xx < 0 || xx >= w) continue;
            sum += curr[yy][xx];
            cnt++;
          }
        }
        next[y][x] = Math.round((sum / cnt) * 100) / 100;
      }
    }
    curr = next;
  }
  return curr;
}

function extractGrayMatrixFromCanvas(sourceEl, targetW = 64, targetH = 48) {
  const tmp = document.createElement("canvas");
  tmp.width = targetW;
  tmp.height = targetH;
  const ctx = tmp.getContext("2d");
  ctx.drawImage(sourceEl, 0, 0, targetW, targetH);
  const data = ctx.getImageData(0, 0, targetW, targetH).data;
  const gray = [];
  for (let y = 0; y < targetH; y++) {
    const row = [];
    for (let x = 0; x < targetW; x++) {
      const idx = (y * targetW + x) * 4;
      const lum = 0.299 * data[idx] + 0.587 * data[idx + 1] + 0.114 * data[idx + 2];
      row.push(Math.round(lum * 100) / 100);
    }
    gray.push(row);
  }
  return gray;
}

function detectMotionBox(prevGray, currGray, dispW, dispH) {
  if (!prevGray) return null;
  const gh = currGray.length;
  const gw = gh > 0 ? currGray[0].length : 0;
  let minX = gw, minY = gh, maxX = -1, maxY = -1, changed = 0;
  for (let y = 0; y < gh; y++) {
    for (let x = 0; x < gw; x++) {
      if (Math.abs(currGray[y][x] - prevGray[y][x]) > 18) {
        changed++;
        if (x < minX) minX = x;
        if (x > maxX) maxX = x;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
      }
    }
  }
  if (changed < 10 || maxX < 0) return null;
  const sx = dispW / gw, sy = dispH / gh;
  return { x: minX * sx, y: minY * sy, w: Math.max(20, (maxX - minX + 1) * sx), h: Math.max(20, (maxY - minY + 1) * sy) };
}

function seekVideoToTime(video, targetSec) {
  return new Promise((resolve) => {
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      video.removeEventListener("seeked", onSeeked);
      resolve();
    };
    const onSeeked = () => done();
    video.addEventListener("seeked", onSeeked);
    video.currentTime = targetSec;
    setTimeout(done, 350);
  });
}

function updateTopbarTelemetry(tFinal, liveness = null) {
  const trustEl = document.getElementById("topLiveTrust");
  const liveEl = document.getElementById("topLiveLiveness");
  if (trustEl && tFinal !== null && tFinal !== undefined) {
    trustEl.textContent = `Trust: ${Number(tFinal).toFixed(1)}`;
    trustEl.className = "pill " + (tFinal >= 80 ? "pill-ok" : tFinal >= 50 ? "pill-warn" : "pill-danger");
  }
  if (liveEl && liveness !== null && liveness !== undefined) {
    liveEl.textContent = `Liveness: ${Number(liveness).toFixed(2)}`;
    liveEl.className = "pill " + (liveness >= 0.85 ? "pill-ok" : liveness >= 0.5 ? "pill-warn" : "pill-danger");
  }
}

function renderSafetyVerdict({ tFinal, liveness, freezeDetected, blurDetected, mismatchDetected, tCve, pausedOrStopped = false }) {
  updateTopbarTelemetry(tFinal, liveness);
  const banner = document.getElementById("videoVerdictBanner");
  banner.classList.remove("flash-update");
  void banner.offsetWidth;
  banner.classList.add("flash-update");
  const reasons = [];
  if (freezeDetected) reasons.push("Video stopped / frozen (25+ identical frames)");
  if (blurDetected) reasons.push("Sudden blur or lens occlusion detected");
  if (mismatchDetected) reasons.push("Resolution downgraded below Tier 1 banner spec");
  if (tCve !== null && tCve < 50) reasons.push("Weak camera cyber posture (Channel A < 50)");

  if (tFinal >= 80 && reasons.length === 0) {
    banner.innerHTML = `<span class="pill pill-ok">SAFE (GENUINE LIVE FEED)</span> &nbsp;Trust <strong>${tFinal.toFixed(1)}/100</strong> • Live motion &amp; sharpness verified.`;
  } else if (tFinal >= 50 && reasons.length === 0) {
    banner.innerHTML = `<span class="pill pill-warn">CAUTION (MEDIUM TRUST)</span> &nbsp;Trust <strong>${tFinal.toFixed(1)}/100</strong> • Minor signal or posture warning (triage).`;
  } else {
    const why = reasons.length ? reasons.join("; ") : (pausedOrStopped ? "Stream stopped / paused" : "Trust score below 50");
    banner.innerHTML = `<span class="pill pill-danger">UNSAFE / LOW TRUST</span> &nbsp;Trust <strong>${tFinal.toFixed(1)}/100</strong> (L=${liveness.toFixed(2)}) — ${why}.`;
  }
}

document.getElementById("btnAnalyzeVideo").onclick = async () => {
  const deviceId = document.getElementById("vidDeviceSelect").value;
  if (!deviceId) return alert("Register or select a camera first.");
  if (!state.videoMode) {
    document.getElementById("btnGenTestVideo").click();
  }

  const perturb = document.getElementById("mirrorPerturbSelect").value;
  const prog = document.getElementById("videoProgress");
  prog.textContent = `Scanning full video across 32 frames (test mode: ${perturb})…`;

  const framesPayload = [];
  let prevGray = null;
  let frozenBaselineGray = null;
  let motionFrames = 0;
  let breachDetected = false;
  let lastBbox = null;

  const numSamples = 32;

  if (state.videoMode === "demo") {
    for (let i = 0; i < numSamples; i++) {
      const demoStep = (perturb === "freeze" && i >= 3) ? 2 : (i % 30);
      const { bbox, inZone } = drawDemoSceneFrame(demoStep);
      let gray = extractGrayMatrixFromCanvas(vidCanvas, 64, 48);
      if (perturb === "blur" && i >= 4) {
        gray = boxBlurGrayMatrix(gray, 4);
      }
      if (perturb === "freeze") {
        if (i < 3) frozenBaselineGray = gray;
        else gray = frozenBaselineGray;
      }
      if (detectMotionBox(prevGray, gray, vidCanvas.width, vidCanvas.height)) motionFrames++;
      if (inZone) breachDetected = true;
      lastBbox = bbox;
      prevGray = gray;
      const wSend = perturb === "mismatch" ? 640 : 1920;
      const hSend = perturb === "mismatch" ? 480 : 1080;
      framesPayload.push({ width: wSend, height: hSend, gray });
      await new Promise((r) => setTimeout(r, 15));
    }
  } else {
    const srcW = perturb === "mismatch" ? 640 : (videoEl.videoWidth || 1280);
    const srcH = perturb === "mismatch" ? 480 : (videoEl.videoHeight || 720);
    if (state.videoMode === "file") {
      videoEl.pause();
    }
    const dur = (state.videoMode === "file" && videoEl.duration && isFinite(videoEl.duration)) ? videoEl.duration : 0;
    for (let i = 0; i < numSamples; i++) {
      if (dur > 0 && !(perturb === "freeze" && i >= 3)) {
        const tTarget = (i / Math.max(1, numSamples - 1)) * Math.max(0.05, dur - 0.05);
        await seekVideoToTime(videoEl, tTarget);
      } else {
        await new Promise((r) => setTimeout(r, 50));
      }
      let gray = extractGrayMatrixFromCanvas(videoEl, 64, 48);
      if (perturb === "blur" && i >= 4) {
        gray = boxBlurGrayMatrix(gray, 4);
      }
      if (perturb === "freeze") {
        if (i < 3) frozenBaselineGray = gray;
        else gray = frozenBaselineGray;
      }
      const box = detectMotionBox(prevGray, gray, ovCanvas.width, ovCanvas.height);
      if (box) {
        motionFrames++;
        lastBbox = box;
        const cx = (box.x + box.w / 2) / ovCanvas.width;
        const cy = (box.y + box.h / 2) / ovCanvas.height;
        const inZone = cx >= RESTRICTED_ZONE.x && cx <= RESTRICTED_ZONE.x + RESTRICTED_ZONE.w &&
                       cy >= RESTRICTED_ZONE.y && cy <= RESTRICTED_ZONE.y + RESTRICTED_ZONE.h;
        if (inZone) breachDetected = true;
        drawRestrictedZoneOverlay(box, inZone ? "PERIMETER BREACH" : "MOTION DETECTED");
      } else {
        drawRestrictedZoneOverlay(null);
      }
      prevGray = gray;
      framesPayload.push({ width: srcW, height: srcH, gray });
    }
  }

  const tracks = lastBbox
    ? [{
        track_id: 1,
        label: "person",
        x: lastBbox.x,
        y: lastBbox.y,
        w: lastBbox.w,
        h: lastBbox.h,
        dwell_seconds: motionFrames >= 12 ? 18.0 : 4.0,
        in_restricted_zone: breachDetected,
      }]
    : [];

  prog.textContent = "Sending extracted frames to backend Tier 2 engine + IG-DCTF Algorithm 1…";
  const res = await fetch(`/api/devices/${deviceId}/analyze-video`, {
    method: "POST",
    headers: apiHeaders(),
    body: JSON.stringify({ frames: framesPayload, tracks, score_event: true }),
  });
  const data = await res.json();
  const sumBox = document.getElementById("videoSummaryBox");
  if (!res.ok) {
    sumBox.innerHTML = `<span class="pill pill-danger">HTTP ${res.status}</span> ${data.detail}`;
    document.getElementById("videoVerdictBanner").innerHTML = `<span class="pill pill-danger">BLOCKED (${res.status})</span> ${data.detail}`;
    prog.textContent = "Video analysis blocked by backend policy.";
    return;
  }

  const dec = data.decision;
  const alertText = data.rule_alerts.length
    ? data.rule_alerts.map((a) => a.event_type.toUpperCase()).join(", ")
    : (motionFrames > 0 ? "MOTION ACTIVITY" : "NO MOTION / STATIC");

  renderSafetyVerdict({
    tFinal: dec ? dec.t_final : 0,
    liveness: data.min_liveness,
    freezeDetected: data.freeze_detected,
    blurDetected: data.blur_detected,
    mismatchDetected: data.resolution_mismatch_detected,
    tCve: dec ? dec.t_cve : null,
  });

  sumBox.innerHTML = `
    <div><strong>Detection Result:</strong> ${alertText} (motion in ${motionFrames}/${data.frame_count} frames)</div>
    <div style="margin-top:6px;">
      <strong>Tier 2 Liveness L:</strong> ${data.min_liveness.toFixed(2)} |
      <strong>Freeze:</strong> ${data.freeze_detected ? "YES" : "No"} |
      <strong>Blur:</strong> ${data.blur_detected ? "YES" : "No"} |
      <strong>Resolution Mismatch:</strong> ${data.resolution_mismatch_detected ? "YES" : "No"}
    </div>
    <div style="margin-top:6px;">
      <strong>IG-DCTF Final Trust:</strong> ${dec ? dec.t_final.toFixed(1) + " (" + dec.tier.toUpperCase() + " → " + dec.dispatch_action + ")" : "N/A"}
    </div>
  `;

  document.getElementById("videoFrameBody").innerHTML = data.frames
    .map(
      (f) => `
      <tr>
        <td>#${f.frame_index}</td>
        <td class="mono">${f.phash_hex}</td>
        <td>${f.hamming_distance}</td>
        <td>${f.laplacian_variance.toFixed(1)}</td>
        <td>${f.blur_score.toFixed(2)}</td>
        <td>F=${f.freeze_flag} / M=${f.mismatch_flag}</td>
        <td><strong>${f.liveness.toFixed(2)}</strong></td>
      </tr>`
    )
    .join("");

  if (dec) renderDecision(dec);
  prog.textContent = "Video analysis & IG-DCTF scoring complete.";
  await checkHealth();
};

// SEE-THROUGH FORENSIC MIRROR OVERLAY
const mirrorState = {
  running: false,
  inFlight: false,
  timer: null,
  sessionId: "mirror-" + Date.now(),
  step: 0,
  demoStep: 0,
  prevFullGray: null,
  prevLensGray: null,
  frozenFullGray: null,
  frozenLensCanvas: null,
  blurLatched: null,
  dragging: false,
  splitDragging: false,
  dragOffsetX: 0,
  dragOffsetY: 0,
};

const videoStageEl = document.getElementById("videoStage");
const mirrorLensEl = document.getElementById("mirrorLens");
const mirrorLensCanvas = document.getElementById("mirrorLensCanvas");
const mirrorLensCtx = mirrorLensCanvas.getContext("2d", { willReadFrequently: true });
const mirrorSplitEl = document.getElementById("mirrorSplitOverlay");
const mirrorSplitCanvas = document.getElementById("mirrorSplitCanvas");
const mirrorSplitCtx = mirrorSplitCanvas.getContext("2d", { willReadFrequently: true });
const mirrorSplitLine = document.getElementById("mirrorSplitLine");

function getActiveVideoSource() {
  if (state.videoMode === "demo" || videoEl.style.display === "none") {
    return vidCanvas;
  }
  return videoEl;
}

function getSourceDims(sourceEl) {
  const w = sourceEl.videoWidth || sourceEl.width || 480;
  const h = sourceEl.videoHeight || sourceEl.height || 270;
  return { w, h };
}

function updateMirrorShapeUI() {
  const mode = document.getElementById("mirrorShapeSelect").value;
  const splitWrap = document.getElementById("mirrorSplitControlWrap");
  if (mode === "lens") {
    mirrorLensEl.classList.remove("hidden");
    mirrorSplitEl.classList.add("hidden");
    splitWrap.style.display = "none";
  } else if (mode === "split") {
    mirrorLensEl.classList.add("hidden");
    mirrorSplitEl.classList.remove("hidden");
    splitWrap.style.display = "flex";
    applySplitWipePosition();
  } else {
    mirrorLensEl.classList.add("hidden");
    mirrorSplitEl.classList.add("hidden");
    splitWrap.style.display = "none";
  }
}

function applySplitWipePosition() {
  const pct = document.getElementById("mirrorSplitSlider").value;
  mirrorSplitLine.style.left = pct + "%";
  mirrorSplitCanvas.style.clipPath = `inset(0 0 0 ${pct}%)`;
}

document.getElementById("mirrorShapeSelect").addEventListener("change", updateMirrorShapeUI);
document.getElementById("mirrorSplitSlider").addEventListener("input", applySplitWipePosition);

mirrorLensEl.addEventListener("pointerdown", (e) => {
  e.preventDefault();
  mirrorState.dragging = true;
  const rect = mirrorLensEl.getBoundingClientRect();
  mirrorState.dragOffsetX = e.clientX - rect.left;
  mirrorState.dragOffsetY = e.clientY - rect.top;
  mirrorLensEl.setPointerCapture(e.pointerId);
});

mirrorLensEl.addEventListener("pointermove", (e) => {
  if (!mirrorState.dragging) return;
  const stageRect = videoStageEl.getBoundingClientRect();
  const maxL = Math.max(0, stageRect.width - mirrorLensEl.offsetWidth);
  const maxT = Math.max(0, stageRect.height - mirrorLensEl.offsetHeight);
  const left = Math.max(0, Math.min(maxL, e.clientX - stageRect.left - mirrorState.dragOffsetX));
  const top = Math.max(0, Math.min(maxT, e.clientY - stageRect.top - mirrorState.dragOffsetY));
  mirrorLensEl.style.left = left + "px";
  mirrorLensEl.style.top = top + "px";
  if (!mirrorState.running) {
    drawLensLivePreview(getActiveVideoSource(), document.getElementById("mirrorPerturbSelect").value);
  }
});

mirrorLensEl.addEventListener("pointerup", () => { mirrorState.dragging = false; });
mirrorLensEl.addEventListener("pointercancel", () => { mirrorState.dragging = false; });

// Allow dragging anywhere across the stage when Split-Screen Slider mode is active
videoStageEl.addEventListener("pointerdown", (e) => {
  if (document.getElementById("mirrorShapeSelect").value !== "split") return;
  mirrorState.splitDragging = true;
  updateSplitFromPointer(e);
});
videoStageEl.addEventListener("pointermove", (e) => {
  if (!mirrorState.splitDragging) return;
  updateSplitFromPointer(e);
});
window.addEventListener("pointerup", () => { mirrorState.splitDragging = false; });

function updateSplitFromPointer(e) {
  const rect = videoStageEl.getBoundingClientRect();
  const pct = Math.max(10, Math.min(90, Math.round(((e.clientX - rect.left) / Math.max(1, rect.width)) * 100)));
  document.getElementById("mirrorSplitSlider").value = String(pct);
  applySplitWipePosition();
}

function drawLensLivePreview(sourceEl, perturbMode) {
  const { w: availW, h: availH } = getSourceDims(sourceEl);
  if (availW <= 0 || availH <= 0) return 0;

  const w = mirrorLensCanvas.width;
  const h = mirrorLensCanvas.height;
  const stageRect = videoStageEl.getBoundingClientRect();
  const lensRect = mirrorLensEl.getBoundingClientRect();
  const rx = Math.max(0, (lensRect.left - stageRect.left) / Math.max(1, stageRect.width));
  const ry = Math.max(0, (lensRect.top - stageRect.top) / Math.max(1, stageRect.height));
  const rw = Math.max(0.05, Math.min(1 - rx, lensRect.width / Math.max(1, stageRect.width)));
  const rh = Math.max(0.05, Math.min(1 - ry, lensRect.height / Math.max(1, stageRect.height)));

  const sx = rx * availW;
  const sy = ry * availH;
  const sw = Math.max(16, rw * availW);
  const sh = Math.max(16, rh * availH);

  mirrorLensCtx.save();
  mirrorLensCtx.clearRect(0, 0, w, h);
  if (perturbMode === "blur") {
    mirrorLensCtx.filter = "blur(6px) brightness(0.9)";
  } else if (perturbMode === "mismatch") {
    const lowTmp = document.createElement("canvas");
    lowTmp.width = 24;
    lowTmp.height = 18;
    lowTmp.getContext("2d").drawImage(sourceEl, sx, sy, sw, sh, 0, 0, 24, 18);
    mirrorLensCtx.imageSmoothingEnabled = false;
    mirrorLensCtx.drawImage(lowTmp, 0, 0, w, h);
    mirrorLensCtx.restore();
  }
  if (perturbMode !== "mismatch") {
    mirrorLensCtx.drawImage(sourceEl, sx, sy, sw, sh, 0, 0, w, h);
    mirrorLensCtx.restore();
  }

  // Extract 48x36 lens patch for crisp local pixel-motion X-ray
  const patchGray = extractCropGray(sourceEl, sx, sy, sw, sh, 48, 36, perturbMode);
  let movingCells = 0;
  const cellW = w / 48;
  const cellH = h / 36;
  const prev = mirrorState.prevLensGray;

  for (let y = 1; y < 35; y++) {
    for (let x = 1; x < 47; x++) {
      const diff = prev ? Math.abs(patchGray[y][x] - prev[y][x]) : 0;
      const lap = Math.abs(
        patchGray[y - 1][x] + patchGray[y + 1][x] + patchGray[y][x - 1] + patchGray[y][x + 1] - 4 * patchGray[y][x]
      );
      if (diff > 10) {
        movingCells++;
        const alpha = Math.min(0.78, 0.25 + diff / 70);
        mirrorLensCtx.fillStyle = `rgba(45, 212, 191, ${alpha.toFixed(2)})`;
        mirrorLensCtx.fillRect(x * cellW, y * cellH, cellW + 0.6, cellH + 0.6);
      } else if (lap > 30) {
        mirrorLensCtx.fillStyle = "rgba(204, 251, 241, 0.22)";
        mirrorLensCtx.fillRect(x * cellW, y * cellH, cellW, cellH);
      }
    }
  }
  mirrorState.prevLensGray = patchGray;

  // Draw crosshair reticle & visual warning tint for simulated attacks
  mirrorLensCtx.strokeStyle = perturbMode === "freeze" || perturbMode === "blur"
    ? "rgba(251, 113, 133, 0.65)"
    : "rgba(45, 212, 191, 0.55)";
  mirrorLensCtx.lineWidth = 1;
  mirrorLensCtx.beginPath();
  mirrorLensCtx.moveTo(w / 2 - 12, h / 2); mirrorLensCtx.lineTo(w / 2 + 12, h / 2);
  mirrorLensCtx.moveTo(w / 2, h / 2 - 12); mirrorLensCtx.lineTo(w / 2, h / 2 + 12);
  mirrorLensCtx.stroke();

  return Math.round((movingCells / (46 * 34)) * 100);
}

function drawSplitOverlayPreview(sourceEl, prevFullGray, currFullGray, perturbMode) {
  const { w: availW, h: availH } = getSourceDims(sourceEl);
  if (availW <= 0 || availH <= 0) return;
  const w = mirrorSplitCanvas.width;
  const h = mirrorSplitCanvas.height;
  mirrorSplitCtx.save();
  mirrorSplitCtx.clearRect(0, 0, w, h);
  if (perturbMode === "blur") {
    mirrorSplitCtx.filter = "blur(6px) brightness(0.88)";
    mirrorSplitCtx.drawImage(sourceEl, 0, 0, w, h);
  } else if (perturbMode === "mismatch") {
    const lowTmp = document.createElement("canvas");
    lowTmp.width = 40;
    lowTmp.height = 24;
    lowTmp.getContext("2d").drawImage(sourceEl, 0, 0, 40, 24);
    mirrorSplitCtx.imageSmoothingEnabled = false;
    mirrorSplitCtx.drawImage(lowTmp, 0, 0, w, h);
  } else {
    mirrorSplitCtx.drawImage(sourceEl, 0, 0, w, h);
  }
  mirrorSplitCtx.restore();

  if (!prevFullGray) return;
  const gh = currFullGray.length;
  const gw = gh > 0 ? currFullGray[0].length : 0;
  const cellW = w / gw;
  const cellH = h / gh;
  for (let y = 1; y < gh - 1; y++) {
    for (let x = 1; x < gw - 1; x++) {
      const diff = Math.abs(currFullGray[y][x] - prevFullGray[y][x]);
      if (diff > 10) {
        const alpha = Math.min(0.75, 0.22 + diff / 75);
        mirrorSplitCtx.fillStyle = `rgba(45, 212, 191, ${alpha.toFixed(2)})`;
        mirrorSplitCtx.fillRect(x * cellW, y * cellH, cellW + 0.6, cellH + 0.6);
      }
    }
  }
}

function extractCropGray(sourceEl, sx, sy, sw, sh, targetW, targetH, perturbMode) {
  const tmp = document.createElement("canvas");
  tmp.width = targetW;
  tmp.height = targetH;
  const ctx = tmp.getContext("2d");
  if (perturbMode === "blur") ctx.filter = "blur(5px)";
  ctx.drawImage(sourceEl, sx, sy, sw, sh, 0, 0, targetW, targetH);
  const data = ctx.getImageData(0, 0, targetW, targetH).data;
  const gray = [];
  for (let y = 0; y < targetH; y++) {
    const row = [];
    for (let x = 0; x < targetW; x++) {
      const idx = (y * targetW + x) * 4;
      row.push(Math.round((0.299 * data[idx] + 0.587 * data[idx + 1] + 0.114 * data[idx + 2]) * 100) / 100);
    }
    gray.push(row);
  }
  return perturbMode === "blur" ? boxBlurGrayMatrix(gray, 3) : gray;
}

function captureFullFrameGray(sourceEl, perturbMode) {
  const { w: availW, h: availH } = getSourceDims(sourceEl);
  if (availW <= 0 || availH <= 0) return Array.from({ length: 48 }, () => new Array(64).fill(0));
  return extractCropGray(sourceEl, 0, 0, availW, availH, 64, 48, perturbMode);
}

async function resetMirrorSessionUI(notifyServer = true) {
  const deviceId = document.getElementById("vidDeviceSelect").value;
  mirrorState.prevFullGray = null;
  mirrorState.prevLensGray = null;
  mirrorState.frozenFullGray = null;
  mirrorState.blurLatched = null;
  mirrorState.step = 0;
  mirrorLensCtx.clearRect(0, 0, mirrorLensCanvas.width, mirrorLensCanvas.height);
  mirrorSplitCtx.clearRect(0, 0, mirrorSplitCanvas.width, mirrorSplitCanvas.height);
  mirrorLensEl.classList.remove("lens-warn", "lens-danger", "lens-blur");
  if (notifyServer && deviceId) {
    await fetch(`/api/devices/${deviceId}/mirror-reset`, {
      method: "POST",
      headers: apiHeaders(),
      body: JSON.stringify({ session_id: mirrorState.sessionId }),
    }).catch(() => {});
  }
}

async function stepMirrorScan() {
  if (!mirrorState.running || mirrorState.inFlight) return;
  const deviceId = document.getElementById("vidDeviceSelect").value;
  if (!deviceId) return;

  mirrorState.inFlight = true;
  const perturb = document.getElementById("mirrorPerturbSelect").value;
  let sourceEl = getActiveVideoSource();
  let declW = 1920, declH = 1080;

  if (state.videoMode === "demo") {
    if (perturb !== "freeze") {
      mirrorState.demoStep = (mirrorState.demoStep + 1) % 30;
      drawDemoSceneFrame(mirrorState.demoStep);
    }
    sourceEl = vidCanvas;
  } else {
    sourceEl = videoEl;
    declW = videoEl.videoWidth || 1280;
    declH = videoEl.videoHeight || 720;
  }

  if (perturb === "mismatch") {
    declW = 640;
    declH = 480;
  }

  // Ensure blur starts with 1 sharp frame on step 0 so Tier 2 EWMA sharpness baseline initializes above SHARPNESS_MIN_BASELINE
  const effectivePerturbForFrame = (perturb === "blur" && mirrorState.step === 0) ? "normal" : perturb;

  let gray;
  if (perturb === "freeze") {
    if (!mirrorState.frozenFullGray) {
      mirrorState.frozenFullGray = captureFullFrameGray(sourceEl, "normal");
    }
    gray = mirrorState.frozenFullGray;
  } else {
    mirrorState.frozenFullGray = null;
    gray = captureFullFrameGray(sourceEl, effectivePerturbForFrame);
  }

  const shapeMode = document.getElementById("mirrorShapeSelect").value;
  let lensMovePct = 0;
  if (shapeMode === "lens") {
    if (perturb === "freeze") {
      // Keep the frozen look inside the glass mirror too
      lensMovePct = 0;
      if (mirrorState.step === 0 || !mirrorState.prevLensGray) {
        drawLensLivePreview(sourceEl, "normal");
      }
    } else {
      lensMovePct = drawLensLivePreview(sourceEl, effectivePerturbForFrame);
    }
  } else if (shapeMode === "split") {
    drawSplitOverlayPreview(sourceEl, mirrorState.prevFullGray, gray, effectivePerturbForFrame);
  }

  mirrorState.prevFullGray = gray;
  mirrorState.step++;

  try {
    const res = await fetch(`/api/devices/${deviceId}/mirror-frame`, {
      method: "POST",
      headers: apiHeaders(),
      body: JSON.stringify({
        session_id: mirrorState.sessionId,
        width: declW,
        height: declH,
        gray,
        corroboration_count: 2,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      stopMirrorScan();
      document.getElementById("videoSummaryBox").innerHTML = `<span class="pill pill-danger">HTTP ${res.status}</span> ${data.detail}`;
      mirrorState.inFlight = false;
      return;
    }

    const fs = data.frame_stats;
    const dec = data.preview_decision;

    if (perturb === "blur" && fs.blur_score >= 0.5) {
      mirrorState.blurLatched = { tFinal: dec.t_final, liveness: fs.liveness, blurScore: fs.blur_score };
    } else if (perturb !== "blur") {
      mirrorState.blurLatched = null;
    }

    const activeBlur = fs.blur_score >= 0.5 || (perturb === "blur" && mirrorState.blurLatched !== null);
    const effTrust = (perturb === "blur" && mirrorState.blurLatched && fs.blur_score < 0.5) ? mirrorState.blurLatched.tFinal : dec.t_final;
    const effLive = (perturb === "blur" && mirrorState.blurLatched && fs.blur_score < 0.5) ? mirrorState.blurLatched.liveness : fs.liveness;
    const effBlur = (perturb === "blur" && mirrorState.blurLatched && fs.blur_score < 0.5) ? mirrorState.blurLatched.blurScore : fs.blur_score;

    document.getElementById("hudFreeze").textContent =
      fs.freeze_flag ? `STOPPED (${fs.consecutive_freeze_count})` : `${fs.consecutive_freeze_count} / 25`;
    document.getElementById("hudSharp").textContent =
      `${fs.laplacian_variance.toFixed(0)} (avg ${fs.ewma_baseline.toFixed(0)})`;
    document.getElementById("hudLiveness").textContent = `${(effLive * 100).toFixed(0)}% (${effLive.toFixed(2)})`;
    document.getElementById("hudTrust").textContent = `${effTrust.toFixed(1)} / 100`;

    let badgeText = "LIVE & CLEAR";
    const isStoppedOrPaused = state.videoMode !== "demo" && (videoEl.paused || videoEl.ended);
    if (fs.freeze_flag) badgeText = "FROZEN! (UNSAFE)";
    else if (activeBlur) badgeText = "BLURRY! (UNSAFE)";
    else if (fs.mismatch_flag) badgeText = "LOW QUALITY! (UNSAFE)";
    else if (perturb === "freeze") badgeText = `FREEZING (${fs.consecutive_freeze_count}/25)`;
    else if (isStoppedOrPaused) badgeText = `PAUSED (${fs.consecutive_freeze_count}/25)`;
    else if (fs.hamming_distance > 1 || lensMovePct >= 2) badgeText = "MOVEMENT SEEN";
    else badgeText = `STILL (${fs.consecutive_freeze_count}/25)`;

    // Update glass lens visual appearance directly so user sees state feedback on the mirror itself
    mirrorLensEl.classList.toggle("lens-blur", perturb === "blur");
    mirrorLensEl.classList.toggle("lens-danger", Boolean(dec.gate_tripped || fs.freeze_flag || activeBlur || fs.mismatch_flag));
    mirrorLensEl.classList.toggle("lens-warn", !dec.gate_tripped && !activeBlur && (perturb === "freeze" || fs.consecutive_freeze_count >= 5 || effTrust < 80));

    renderSafetyVerdict({
      tFinal: effTrust,
      liveness: effLive,
      freezeDetected: fs.freeze_flag === 1,
      blurDetected: activeBlur,
      mismatchDetected: fs.mismatch_flag === 1,
      tCve: dec.t_cve,
      pausedOrStopped: isStoppedOrPaused,
    });

    document.getElementById("mirrorLensBadge").textContent = badgeText;
    document.getElementById("mirrorLensStats").textContent = `Area=${lensMovePct}% | Sharp=${fs.laplacian_variance.toFixed(0)}`;
    document.getElementById("mirrorLensScore").textContent = `Live=${(effLive * 100).toFixed(0)}%`;

    document.getElementById("videoSummaryBox").innerHTML = `
      <div><strong>What the Mirror Sees:</strong> <span class="pill ${(dec.gate_tripped || activeBlur) ? "pill-danger" : "pill-ok"}">${badgeText}</span></div>
      <div style="margin-top:6px;">
        <strong>Area Movement:</strong> ${lensMovePct}% |
        <strong>Frame Change:</strong> ${fs.hamming_distance} |
        <strong>Blur Level:</strong> ${(effBlur * 100).toFixed(0)}% |
        <strong>Quality Drop:</strong> ${fs.mismatch_flag ? "Yes" : "No"} |
        <strong>Safety Score:</strong> ${effTrust.toFixed(1)} / 100
      </div>
    `;

    const tbody = document.getElementById("videoFrameBody");
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>#${fs.frame_index}</td>
      <td class="mono">${fs.phash_hex}</td>
      <td>${fs.hamming_distance}</td>
      <td>${fs.laplacian_variance.toFixed(1)}</td>
      <td>${fs.blur_score.toFixed(2)}</td>
      <td>F=${fs.freeze_flag} / M=${fs.mismatch_flag}</td>
      <td><strong>${fs.liveness.toFixed(2)}</strong></td>
    `;
    tbody.prepend(tr);
    while (tbody.children.length > 30) tbody.removeChild(tbody.lastChild);
  } catch (err) {
    console.error(err);
  } finally {
    mirrorState.inFlight = false;
  }

  if (mirrorState.running) {
    mirrorState.timer = setTimeout(stepMirrorScan, 115);
  }
}

function stopMirrorScan() {
  mirrorState.running = false;
  mirrorState.inFlight = false;
  if (mirrorState.timer) {
    clearTimeout(mirrorState.timer);
    mirrorState.timer = null;
  }
  mirrorLensEl.classList.remove("scanning");
  const btn = document.getElementById("btnToggleMirrorScan");
  btn.textContent = "Start Live Mirror Check";
  btn.classList.remove("btn-danger");
  btn.classList.add("btn-primary");
}

document.getElementById("mirrorPerturbSelect").addEventListener("change", async () => {
  await resetMirrorSessionUI(true);
  const perturb = document.getElementById("mirrorPerturbSelect").value;
  mirrorLensEl.classList.toggle("lens-blur", perturb === "blur");
  if (!mirrorState.running) {
    drawLensLivePreview(getActiveVideoSource(), perturb);
  }
});

document.getElementById("vidDeviceSelect").addEventListener("change", async () => {
  await resetMirrorSessionUI(true);
});

document.getElementById("btnToggleMirrorScan").onclick = async () => {
  if (mirrorState.running) {
    stopMirrorScan();
    document.getElementById("videoProgress").textContent = "Live Mirror Check paused.";
    return;
  }
  if (!state.videoMode) {
    document.getElementById("btnGenTestVideo").click();
  }
  if (state.videoMode === "file") {
    videoEl.play().catch(() => {});
  }
  await resetMirrorSessionUI(true);
  mirrorState.running = true;
  mirrorLensEl.classList.add("scanning");
  const btn = document.getElementById("btnToggleMirrorScan");
  btn.textContent = "Stop Live Mirror Check";
  btn.classList.remove("btn-primary");
  btn.classList.add("btn-danger");
  document.getElementById("videoProgress").textContent = "Live Mirror Check running — drag the mirror over any area of the video or test Freeze/Blur/Quality problems!";
  stepMirrorScan();
};

document.getElementById("btnResetMirror").onclick = async () => {
  await resetMirrorSessionUI(true);
  document.getElementById("mirrorLensBadge").textContent = "RESET";
  document.getElementById("mirrorLensStats").textContent = "Area=0% | Sharp=-";
  document.getElementById("mirrorLensScore").textContent = "Live=-";
  document.getElementById("hudFreeze").textContent = "0 / 25";
  document.getElementById("hudSharp").textContent = "-";
  document.getElementById("hudLiveness").textContent = "-";
  document.getElementById("hudTrust").textContent = "-";
};

updateMirrorShapeUI();
drawDemoSceneFrame(0);
state.videoMode = "demo";
drawLensLivePreview(vidCanvas, "normal");

// SECTION 5: ATTACKS & AUXILIARY LAB
document.querySelectorAll(".atk-btn").forEach((btn) => {
  btn.onclick = async () => {
    const code = btn.getAttribute("data-atk");
    const out = document.getElementById("atkOutput");
    const camId = state.selectedId || "cam-blr-001";
    if (code === "403") {
      const r = await fetch("/api/events/score", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-Key": "invalid-hacker-key" },
        body: JSON.stringify({ event_id: `atk403-${Date.now()}`, device_id: camId, timestamp: new Date().toISOString() }),
      });
      const d = await r.json();
      out.innerHTML = `<span class="pill pill-danger">HTTP ${r.status}</span> ${d.detail}`;
    } else if (code === "400") {
      const stale = new Date(Date.now() - 180000).toISOString();
      const r = await fetch("/api/events/score", {
        method: "POST",
        headers: apiHeaders(),
        body: JSON.stringify({ event_id: `atk400-${Date.now()}`, device_id: camId, timestamp: stale }),
      });
      const d = await r.json();
      out.innerHTML = `<span class="pill pill-warn">HTTP ${r.status}</span> ${d.detail}`;
    } else if (code === "409") {
      const eid = `replay-${Date.now()}`;
      const payload = JSON.stringify({ event_id: eid, device_id: camId, timestamp: new Date().toISOString() });
      const r1 = await fetch("/api/events/score", { method: "POST", headers: apiHeaders(), body: payload });
      const r2 = await fetch("/api/events/score", { method: "POST", headers: apiHeaders(), body: payload });
      const d2 = await r2.json();
      out.innerHTML = `First send: <strong>HTTP ${r1.status}</strong> → Replay send: <span class="pill pill-warn">HTTP ${r2.status}</span> ${d2.detail}`;
    } else if (code === "429") {
      let lastStatus = 200, lastDetail = "OK";
      for (let i = 0; i < 12; i++) {
        const r = await fetch("/api/events/score", {
          method: "POST",
          headers: apiHeaders(),
          body: JSON.stringify({ event_id: `flood-${Date.now()}-${i}`, device_id: camId, timestamp: new Date().toISOString() }),
        });
        lastStatus = r.status;
        if (!r.ok) {
          lastDetail = (await r.json()).detail;
          break;
        }
      }
      out.innerHTML = `Burst stopped at <span class="pill pill-danger">HTTP ${lastStatus}</span> ${lastDetail}`;
    }
  };
});

document.getElementById("btnRunDecay").onclick = async () => {
  const res = await fetch("/api/auxiliary/decay-preview", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      initial_score: 100.0,
      epss: parseFloat(document.getElementById("decEpss").value),
      kev_fraction: parseFloat(document.getElementById("decKev").value),
      elapsed_hours: parseFloat(document.getElementById("decHours").value),
    }),
  });
  const d = await res.json();
  document.getElementById("decayOutput").innerHTML =
    `Half-life <strong>T_1/2 = ${d.half_life_hours} h</strong> → Score after elapsed time: <strong>${d.decayed_score} / 100</strong>`;
};

document.getElementById("btnRunColdStart").onclick = async () => {
  const ports = document.getElementById("csPorts").value.split(",").map((x) => parseInt(x.trim(), 10)).filter((x) => !isNaN(x));
  const res = await fetch("/api/auxiliary/cold-start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      device_id: "new-unseen-cam",
      manufacturer: document.getElementById("csMfr").value,
      ports,
    }),
  });
  const d = await res.json();
  document.getElementById("coldStartOutput").innerHTML =
    `Estimated Prior: <strong>${d.prior}</strong> (raw=${d.raw_prior}, matched peers=${d.cluster_size}, source=${d.source})`;
};

document.getElementById("btnTestCollusion").onclick = async () => {
  const now = Date.now() / 1000;
  const edges = [
    ["rogue-1", "rogue-2", now - 20],
    ["rogue-2", "rogue-3", now - 18],
    ["rogue-3", "rogue-4", now - 15],
    ["rogue-4", "rogue-1", now - 12],
    ["rogue-1", "rogue-2", now - 10],
    ["rogue-1", "rogue-2", now - 8],
    ["rogue-1", "rogue-2", now - 6],
    ["rogue-1", "rogue-2", now - 4],
    ["rogue-1", "rogue-2", now - 2],
  ];
  const res = await fetch("/api/auxiliary/collusion-test", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ edges }),
  });
  const d = await res.json();
  document.getElementById("collusionOutput").innerHTML = `
    <div><strong>Collusion Flagged:</strong> ${d.collusion_flagged ? "YES" : "No"}</div>
    <div><strong>Velocity Violations (&gt;5/hr):</strong> ${d.velocity_violations.length} | <strong>Cycle Components (|V|≥4):</strong> ${d.collusive_components.length}</div>
    <div class="mono" style="margin-top:4px;">GCN Node Scores: ${JSON.stringify(d.gcn_node_scores)}</div>
  `;
};

// SECTION 6: MERKLE LEDGER
async function loadLedger() {
  const res = await fetch("/api/ledger");
  const data = await res.json();
  const v = data.verification;
  document.getElementById("ledgerSummary").innerHTML = `
    <strong>Chain Valid:</strong> ${v.valid ? "YES" : "NO"} &nbsp;|&nbsp;
    <strong>Entries:</strong> ${v.count} &nbsp;|&nbsp;
    <strong>Merkle Root:</strong> <span class="mono">${v.merkle_root}</span>
  `;
  document.getElementById("ledgerBody").innerHTML = data.entries
    .slice()
    .reverse()
    .map(
      (e) => `
      <tr>
        <td>${e.seq_idx}</td>
        <td><span class="pill ${e.entry_type === "gate_trip" ? "pill-danger" : "pill-ok"}">${e.entry_type}</span></td>
        <td class="mono">${e.event_id}</td>
        <td>${e.device_id}</td>
        <td class="mono">${e.prev_hash.slice(0, 12)}…</td>
        <td class="mono">${e.entry_hash.slice(0, 12)}…</td>
        <td class="mono">T_final=${e.payload.t_final ?? ""}, s=${e.payload.integrity_s ?? ""}</td>
      </tr>`
    )
    .join("");
}

document.getElementById("btnRefreshLedger").onclick = loadLedger;

// SECTION 7: PAPER EVALUATION
async function runPaperEval() {
  const box = document.getElementById("paperResults");
  box.innerHTML = "<p>Running 120-scenario corpus, baselines, ablations, exact McNemar test, and detector benchmarks…</p>";
  const res = await fetch("/api/paper/results");
  const r = await res.json();
  const rows = r.main_comparison
    .map(
      (m) => `
      <tr>
        <td><strong>${m.model}</strong></td>
        <td>${m.accuracy.toFixed(3)} [${m.acc_ci[0].toFixed(3)}, ${m.acc_ci[1].toFixed(3)}]</td>
        <td>${m.recall.toFixed(3)} [${m.rec_ci[0].toFixed(3)}, ${m.rec_ci[1].toFixed(3)}]</td>
        <td>${m.specificity.toFixed(3)}</td>
        <td><strong>${m.f1.toFixed(3)}</strong></td>
        <td>${m.precision.toFixed(3)}</td>
        <td>${m.tp}/${m.fp}/${m.tn}/${m.fn}</td>
      </tr>`
    )
    .join("");
  const ablRows = r.ablation.map((a) => `<tr><td>${a.variant}</td><td>${a.f1.toFixed(3)}</td><td>${a.missed_fabricated}</td><td>${a.false_alarms}</td></tr>`).join("");
  const detRows = r.detector_benchmarks.map((d) => `<tr><td>${d.category}</td><td>${d.n}</td><td>${d.flagged}</td><td>${d.low_trust}</td><td>${d.mean_t_final.toFixed(1)}</td></tr>`).join("");

  box.innerHTML = `
    <h3>Table III — Four-Model Comparison (n=120: 63 fabricated, 57 genuine)</h3>
    <div class="table-wrap"><table class="data-table"><thead><tr><th>Model</th><th>Accuracy [95% CI]</th><th>Recall [95% CI]</th><th>Spec</th><th>F1</th><th>Prec</th><th>TP/FP/TN/FN</th></tr></thead><tbody>${rows}</tbody></table></div>
    <p class="hint" style="margin-top:8px;">Exact McNemar (IG-DCTF vs Advanced): b=${r.mcnemar.ig_only_correct}, c=${r.mcnemar.adv_only_correct}, p=${r.mcnemar.p_value.toExponential(2)} | Threshold Sweep (42 pairs): F1=${r.threshold_sweep.min_f1.toFixed(3)}–${r.threshold_sweep.max_f1.toFixed(3)} | Latency: ${r.latency_us.full_pipeline_us.toFixed(2)} us/event</p>
    <h3>Ablation Study (Fig. 9)</h3>
    <div class="table-wrap"><table class="data-table"><thead><tr><th>Variant</th><th>F1</th><th>Missed (of 63)</th><th>False Alarms</th></tr></thead><tbody>${ablRows}</tbody></table></div>
    <h3 style="margin-top:12px;">Table V — Detector Benchmarks</h3>
    <div class="table-wrap"><table class="data-table"><thead><tr><th>Category</th><th>n</th><th>Flagged</th><th>Low Trust</th><th>Mean T_final</th></tr></thead><tbody>${detRows}</tbody></table></div>
  `;
}

document.getElementById("btnRunPaper").onclick = runPaperEval;

// SMOOTH SCROLL-REVEAL, AMBIENT BACKGROUND PARALLAX & HEXAGONAL BACK-TO-TOP
const scrollTopBtn = document.getElementById("btnScrollTop");
const ambientBgEl = document.getElementById("ambientBg");
const bgHexEl = document.querySelector(".bg-geo-hex");
const bgDiamondEl = document.querySelector(".bg-geo-diamond");

window.addEventListener("scroll", () => {
  const y = window.scrollY;
  if (scrollTopBtn) {
    if (y > 220) scrollTopBtn.classList.add("visible");
    else scrollTopBtn.classList.remove("visible");
  }
  if (ambientBgEl) {
    const shiftY = Math.min(95, y * 0.045);
    ambientBgEl.style.transform = `translate3d(0, ${-shiftY.toFixed(1)}px, 0)`;
  }
  if (bgHexEl) {
    bgHexEl.style.marginTop = `${Math.min(70, y * 0.03).toFixed(1)}px`;
  }
  if (bgDiamondEl) {
    bgDiamondEl.style.marginTop = `${-Math.min(60, y * 0.025).toFixed(1)}px`;
  }
}, { passive: true });

if (scrollTopBtn) {
  scrollTopBtn.onclick = () => window.scrollTo({ top: 0, behavior: "smooth" });
}

function observeScrollCards() {
  const targets = document.querySelectorAll(".reveal-left, .reveal-right, .reveal-up");
  if (!("IntersectionObserver" in window)) {
    targets.forEach((el) => el.classList.add("is-visible"));
    return;
  }

  const io = new IntersectionObserver(
    (entries) => {
      entries.forEach((en) => {
        if (en.isIntersecting) {
          en.target.classList.add("is-visible");
          const cards = en.target.querySelectorAll(".step-card, .glossary-item");
          cards.forEach((card, i) => {
            card.style.transitionDelay = `${Math.min(i, 7) * 65}ms`;
          });
          io.unobserve(en.target);
        }
      });
    },
    { threshold: 0.06, rootMargin: "0px 0px -24px 0px" }
  );

  targets.forEach((el) => io.observe(el));
}

// WEBSOCKET LIVE STREAM
function connectWS() {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${location.host}/ws/events`);
  const badge = document.getElementById("wsStatus");
  ws.onopen = () => { badge.className = "pill pill-ok"; badge.textContent = "Live Feed: Connected"; };
  ws.onclose = () => { badge.className = "pill pill-warn"; badge.textContent = "Live Feed: Reconnecting…"; setTimeout(connectWS, 2000); };
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    const feed = document.getElementById("liveFeed");
    const div = document.createElement("div");
    if (msg.type === "gate_trip") {
      div.className = "feed-item trip";
      div.innerHTML = `<span><strong>SAFETY LOCK TRIPPED</strong> on ${msg.device_id}: video/signal looked fake (${(msg.integrity_s * 100).toFixed(0)}%) → score dropped to ${msg.t_final.toFixed(1)}</span><span class="mono">Log #${msg.ledger_index}</span>`;
    } else if (msg.type === "decision") {
      const d = msg.decision;
      div.className = "feed-item";
      div.innerHTML = `<span><strong>${d.device_id}</strong> → ${d.tier === "high" ? "Safe (Emergency)" : d.tier === "medium" ? "Review Needed" : "Unsafe (Blocked)"} | Health=${d.t_cve.toFixed(0)}, Final=${d.t_final.toFixed(1)}</span><span class="mono">${d.ledger_hash ? d.ledger_hash.slice(0, 10) : ""}</span>`;
    }
    feed.prepend(div);
  };
}

renderGlossary();
drawGateChart();
drawDecisionMap();
fetchDevices();
loadDistanceMatrix();
loadLedger();
checkHealth();
connectWS();
observeScrollCards();
