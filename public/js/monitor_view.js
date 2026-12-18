import { apiRequest, esc, getBackendMode, getCurrentSpaceId, loadPairingQrSvg } from "./api.js";

function batteryColor(pct) {
  if (pct <= 20) return "var(--danger)";
  if (pct <= 45) return "var(--warn)";
  return "var(--ok)";
}

function formatTime(iso) {
  if (!iso) return "Just now";
  try {
    return new Date(iso).toLocaleString([], {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}

export async function renderMonitorView(container, bundle, ctx) {
  const spaceId = bundle.workspace_id || getCurrentSpaceId();
  const pings = bundle.telemetry_pings || [];
  const latestPing = pings[0] || null;
  const activeSos = (bundle.sos_events || []).filter((s) => s.active);
  const duressSos = activeSos.filter((s) => s.duress_triggered);
  const armedCheckin = (bundle.safety_checkins || []).find((c) => c.status === "ARMED") || null;
  const pinLocked = Boolean(bundle.sos_security?.pin_lock_enabled);
  const transitRefs = (bundle.referrals || []).filter((r) => ["Referred", "In Transit"].includes(r.status));
  const scamAlerts = (bundle.scam_scans || []).filter((s) => s.verdict === "Scam" && !s.reported_1930);
  const redVitals = (bundle.recovery_vitals || []).filter((v) => v.escalation_zone === "RED");
  const latestVital = (bundle.recovery_vitals || []).slice(-1)[0] || null;

  const isHi = ctx.lang === "hi";
  const shareUrl = `${window.location.origin}/?space=${encodeURIComponent(spaceId)}`;
  const backendMode = getBackendMode();
  const kvActive = Boolean(bundle.cloud_kv_configured);
  const alertsOn = localStorage.getItem("rc_live_alerts") === "1";
  const autoBeaconOn = ctx.isAutoBeaconEnabled ? ctx.isAutoBeaconEnabled() : false;

  container.innerHTML = `
    <section class="security-banner">
      <div>
        <span class="badge badge-info">REAL-TIME MOBILE &amp; TELEMETRY MONITOR</span>
        <h2 style="margin:0.35rem 0 0.25rem;">
          ${isHi ? "लाइव परिवार और 108 निगरानी कक्ष" : "Live Multi-Phone Monitoring &amp; Telemetry Command"}
        </h2>
        <div style="opacity:0.92;font-size:0.92rem;">
          Workspace: <strong>${esc(spaceId)}</strong> • Mode: <strong>${esc(backendMode === "cloud" ? "Vercel Cloud Live" : "Browser Standalone")}</strong>
          • Cloud Redis Sync: <strong>${kvActive ? "Configured (Cross-Phone Sync)" : "Local / Ephemeral (Add Upstash Redis for cross-device Vercel sync)"}</strong>
        </div>
      </div>
      <div class="form-inline">
        <button id="mon-refresh-now" class="btn btn-primary" type="button">Sync Now (5s Auto)</button>
        <button id="mon-toggle-alerts" class="btn ${alertsOn ? "btn-teal" : "btn-outline"}" type="button">
          ${alertsOn ? "Alerts + Sound: ON" : "Enable Alert Chime"}
        </button>
        <button id="mon-open-space" class="btn btn-warn" type="button">Pair Phone / Space</button>
      </div>
    </section>

    ${
      duressSos.length > 0
        ? `
      <div class="duress-banner">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.75rem;">
          <div>
            <strong>COERCION / SILENT DURESS PIN ALERT (${duressSos.length})</strong>
            <div style="font-size:0.9rem;margin-top:0.2rem;">
              Elder entered a <strong>Duress Trap PIN</strong> (${esc(duressSos[0].trigger_source)}). Victim screen shows "All Clear" — call 112 or contact family safely WITHOUT tipping off the coercer!
            </div>
            <div style="font-size:0.84rem;margin-top:0.2rem;"><code>${esc(duressSos[0].sms_payload)}</code></div>
          </div>
          <button class="btn btn-outline resolve-sos-btn" style="background:#fff;color:#7f1d1d;" data-sos-id="${esc(duressSos[0].id)}" type="button">Guardian Resolve (Safe-PIN)</button>
        </div>
      </div>
    `
        : ""
    }

    ${
      activeSos.length > 0 && duressSos.length === 0
        ? `
      <div class="alert-banner danger">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.75rem;">
          <div>
            <strong>ACTIVE EMERGENCY SOS DETECTED (${activeSos.length}) ${activeSos[0].silent_mode ? "• SILENT COVERT" : ""}</strong>
            <div style="font-size:0.9rem;margin-top:0.2rem;">${esc(activeSos[0].sms_payload)}</div>
          </div>
          <button class="btn btn-dark resolve-sos-btn" data-sos-id="${esc(activeSos[0].id)}" type="button">Mark SOS Safe / Resolved</button>
        </div>
      </div>
    `
        : ""
    }

    ${
      armedCheckin
        ? `<div class="alert-banner warn">
            <strong>DEAD-MAN SAFETY WATCH ARMED:</strong> ${esc(armedCheckin.label)} — Expires ${esc(armedCheckin.expires_at.replace("T", " ").slice(0, 19))} UTC
          </div>`
        : ""
    }

    <div class="metrics-strip">
      <div class="metric-card">
        <div class="metric-num" style="color:${latestPing && latestPing.battery_pct <= 20 ? "var(--danger)" : "var(--ok)"};">
          ${latestPing ? `${esc(latestPing.battery_pct)}%` : "--"}
        </div>
        <div class="metric-lbl">Latest Device Battery (${latestPing ? esc(latestPing.device_role) : "No ping yet"})</div>
      </div>
      <div class="metric-card">
        <div class="metric-num" style="color:${activeSos.length ? "var(--danger)" : "var(--primary)"};">
          ${activeSos.length} Active
        </div>
        <div class="metric-lbl">Live SOS Beacons</div>
      </div>
      <div class="metric-card">
        <div class="metric-num" style="color:${transitRefs.length ? "var(--warn)" : "var(--ok)"};">
          ${transitRefs.length} Corridor
        </div>
        <div class="metric-lbl">Open Clinic → Hospital Transfers</div>
      </div>
      <div class="metric-card">
        <div class="metric-num" style="color:${latestVital?.escalation_zone === "RED" ? "var(--danger)" : "var(--ok)"};">
          ${latestVital ? `${esc(latestVital.systolic)}/${esc(latestVital.diastolic)}` : "--"}
        </div>
        <div class="metric-lbl">Latest Vitals • SpO2 ${latestVital ? `${esc(latestVital.spo2)}%` : "--"} (${latestVital ? esc(latestVital.escalation_zone) : "N/A"})</div>
      </div>
    </div>

    <div class="grid-2">
      <section class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">${isHi ? "मोबाइल फोन से लाइव लोकेशन व बैटरी भेजें" : "Broadcast Live Phone Heartbeat (Battery + GPS)"}</h3>
            <p class="muted" style="margin:0.2rem 0 0;">Tap below from an elder's phone, 108 ambulance, or caregiver mobile to push real-time status.</p>
          </div>
          <span class="live-dot" title="Real-Time Telemetry">LIVE</span>
        </div>

        <div class="form-row">
          <div class="grid-2" style="gap:0.6rem;">
            <div>
              <label class="muted">Device Role</label>
              <select id="ping-role" class="select">
                <option value="Senior Phone (${esc(bundle.profile.full_name)})">Senior Phone (${esc(bundle.profile.full_name)})</option>
                <option value="Family Caregiver Phone">Family Caregiver Phone</option>
                <option value="108 Ambulance Crew">108 Ambulance Crew</option>
                <option value="PHC Rural Clinic Desk">PHC Rural Clinic Desk</option>
              </select>
            </div>
            <div>
              <label class="muted">Safety / Check-in Status</label>
              <select id="ping-status" class="select">
                <option value="Awake & Safe">Awake &amp; Safe</option>
                <option value="Evening Meds Taken">Morning / Evening Meds Taken</option>
                <option value="En Route to Hospital">En Route to Hospital</option>
                <option value="Needs Callback Check">Needs Family Callback Check</option>
              </select>
            </div>
          </div>
          <div>
            <label class="muted">Location Note / Ward</label>
            <input id="ping-loc" class="input" value="${esc(bundle.profile.village_or_city || "Home")}" />
          </div>
        </div>

        <div class="form-inline">
          <button id="btn-send-ping" class="btn btn-primary btn-lg" type="button">Send Live Phone Ping Now</button>
          <button id="btn-auto-beacon" class="btn ${autoBeaconOn ? "btn-teal" : "btn-outline"}" type="button">
            ${autoBeaconOn ? "Auto-Beacon: Every 30s ON" : "Start 30s Auto-Beacon"}
          </button>
        </div>

        <hr style="border:none;border-top:1px solid var(--border);margin:1rem 0;" />

        <h4 style="margin:0 0 0.6rem;">Recent Live Telemetry Stream</h4>
        ${pings
          .map(
            (p) => `
          <div class="item-row">
            <div style="flex:1;min-width:220px;">
              <strong>${esc(p.device_role)}</strong>
              <span class="badge ${p.awake_status.includes("Transit") || p.awake_status.includes("Needs") ? "badge-yellow" : "badge-green"}" style="margin-left:0.4rem;">
                ${esc(p.awake_status)}
              </span>
              <div class="muted" style="font-size:0.82rem;margin-top:0.2rem;">
                ${esc(p.location_label || "Mobile Location")} • Net: <strong>${esc(p.network_type)}</strong> • ${esc(formatTime(p.pinged_at))}
              </div>
              ${
                p.latitude != null && p.longitude != null
                  ? `<a class="muted" style="font-size:0.8rem;" href="https://www.openstreetmap.org/?mlat=${esc(p.latitude)}&mlon=${esc(p.longitude)}#map=15/${esc(p.latitude)}/${esc(p.longitude)}" target="_blank" rel="noopener noreferrer">
                      GPS: ${Number(p.latitude).toFixed(4)}, ${Number(p.longitude).toFixed(4)} (Open Map ↗)
                    </a>`
                  : ""
              }
            </div>
            <div style="min-width:92px;text-align:right;">
              <div style="font-weight:900;font-size:1.05rem;color:${batteryColor(p.battery_pct)};">${esc(p.battery_pct)}% Bat</div>
              <div style="height:6px;background:var(--border);border-radius:99px;overflow:hidden;margin-top:0.25rem;">
                <div style="width:${esc(p.battery_pct)}%;height:100%;background:${batteryColor(p.battery_pct)};"></div>
              </div>
            </div>
          </div>
        `
          )
          .join("")}
      </section>

      <div style="display:grid;gap:1rem;align-content:start;">
        <section class="card">
          <div class="card-header">
            <div>
              <h3 class="card-title">Share &amp; Connect Other Phones</h3>
              <p class="muted" style="margin:0.2rem 0 0;">Anyone can scan this QR or open your invite link on mobile — zero app store install needed.</p>
            </div>
            <span class="badge badge-info">${esc(spaceId)}</span>
          </div>
          <div class="grid-2" style="align-items:center;gap:0.9rem;">
            <div id="mon-pair-qr" class="qr-frame" style="min-height:150px;">Generating Pairing QR...</div>
            <div>
              <div class="muted" style="margin-bottom:0.35rem;">Private Workspace Invite Link:</div>
              <input id="mon-share-url" class="input" readonly value="${esc(shareUrl)}" style="font-size:0.8rem;" />
              <div class="form-inline" style="margin-top:0.65rem;">
                <button id="mon-copy-link" class="btn btn-primary" type="button">Copy Invite Link</button>
                <button id="mon-switch-space" class="btn btn-outline" type="button">New / Join Space</button>
              </div>
            </div>
          </div>
        </section>

        <section class="card">
          <h3 class="card-title" style="margin-bottom:0.65rem;">Active Risk &amp; Hospital Corridor Radar</h3>
          ${
            scamAlerts.length
              ? `<div class="alert-banner warn">
                  <strong>${scamAlerts.length} Unreported Scam Case(s):</strong> Latest ${esc(scamAlerts[0].case_id)} —
                  <button class="btn btn-outline" style="padding:0.3rem 0.6rem;min-height:30px;margin-left:0.4rem;" data-nav="raksha" type="button">Open 1930 Kit</button>
                </div>`
              : `<div class="alert-banner ok">Zero unfiled high-risk scam holds right now.</div>`
          }
          ${
            redVitals.length
              ? `<div class="alert-banner danger">
                  <strong>RED Zone Vitals Alert:</strong> ${esc(redVitals[redVitals.length - 1].systolic)}/${esc(redVitals[redVitals.length - 1].diastolic)} mmHg, SpO2 ${esc(redVitals[redVitals.length - 1].spo2)}%
                </div>`
              : ""
          }
          ${
            transitRefs.length
              ? transitRefs
                  .map(
                    (r) => `
                  <div class="item-row">
                    <div>
                      <strong>${esc(r.referral_code)} • ${esc(r.patient_name)}</strong>
                      <div class="muted" style="font-size:0.82rem;">${esc(r.from_clinic)} → ${esc(r.to_hospital)} (${esc(r.ambulance_unit || "108 Pending")})</div>
                    </div>
                    <span class="badge badge-priority">${esc(r.status)}</span>
                  </div>`
                  )
                  .join("")
              : `<p class="muted" style="margin:0;">All rural clinic referrals have reached hospital handoff.</p>`
          }
        </section>
      </div>
    </div>
  `;

  loadPairingQrSvg(spaceId).then((svg) => {
    const el = document.getElementById("mon-pair-qr");
    if (el) el.innerHTML = svg;
  });

  document.getElementById("mon-refresh-now").addEventListener("click", async () => {
    await ctx.refresh();
    ctx.toast("Synced latest cloud state.");
  });

  document.getElementById("mon-open-space").addEventListener("click", ctx.openWorkspaceModal);
  document.getElementById("mon-switch-space").addEventListener("click", ctx.openWorkspaceModal);

  document.getElementById("mon-copy-link").addEventListener("click", async () => {
    const inp = document.getElementById("mon-share-url");
    try {
      await navigator.clipboard.writeText(inp.value);
      ctx.toast("Invite link copied! Share on WhatsApp with family.");
    } catch {
      inp.select();
      ctx.toast("Select and copy the workspace URL.");
    }
  });

  document.getElementById("mon-toggle-alerts").addEventListener("click", async () => {
    const next = localStorage.getItem("rc_live_alerts") === "1" ? "0" : "1";
    localStorage.setItem("rc_live_alerts", next);
    if (next === "1" && "Notification" in window && Notification.permission === "default") {
      try {
        await Notification.requestPermission();
      } catch {
        // Ignore
      }
    }
    ctx.toast(next === "1" ? "Real-time chimes & notifications enabled." : "Real-time chimes muted.");
    renderMonitorView(container, bundle, ctx);
  });

  document.getElementById("btn-send-ping").addEventListener("click", async () => {
    const role = document.getElementById("ping-role").value;
    const status = document.getElementById("ping-status").value;
    const loc = document.getElementById("ping-loc").value.trim() || "Mobile Check-in";
    await sendLiveDevicePing({ role, status, loc, toast: ctx.toast, refresh: ctx.refresh });
  });

  document.getElementById("btn-auto-beacon").addEventListener("click", () => {
    if (ctx.toggleAutoBeacon) {
      const enabled = ctx.toggleAutoBeacon(
        () => document.getElementById("ping-role")?.value || `Senior Phone (${bundle.profile.full_name})`,
        () => document.getElementById("ping-loc")?.value || bundle.profile.village_or_city || "Home"
      );
      ctx.toast(enabled ? "30s live mobile beacon started!" : "30s auto-beacon stopped.");
      renderMonitorView(container, bundle, ctx);
    }
  });

  container.querySelectorAll(".resolve-sos-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      let pin = "";
      if (pinLocked) {
        pin = window.prompt("Enter Family Safe-PIN to resolve active SOS:") || "";
        if (!pin) return;
      }
      try {
        await apiRequest("/api/sos/resolve", {
          method: "POST",
          body: JSON.stringify({ id: Number(btn.getAttribute("data-sos-id")), pin }),
        });
        ctx.toast("SOS marked safe & resolved.");
        await ctx.refresh();
      } catch (err) {
        ctx.toast(err.message);
      }
    });
  });

  container.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.addEventListener("click", () => ctx.setMode(btn.getAttribute("data-nav")));
  });
}

export async function sendLiveDevicePing({ role, status, loc, toast, refresh }) {
  let batteryPct = 85;
  try {
    if (navigator.getBattery) {
      const bat = await navigator.getBattery();
      batteryPct = Math.round((bat.level || 0.85) * 100);
    }
  } catch {
    // Fallback cleanly when Battery API unavailable
  }

  let lat = null;
  let lon = null;
  try {
    if (navigator.geolocation) {
      const pos = await new Promise((resolve, reject) =>
        navigator.geolocation.getCurrentPosition(resolve, reject, { timeout: 2200 })
      );
      lat = pos.coords.latitude;
      lon = pos.coords.longitude;
    }
  } catch {
    // Fallback cleanly without GPS
  }

  const netType = (navigator.connection && navigator.connection.effectiveType
    ? String(navigator.connection.effectiveType).toUpperCase()
    : navigator.onLine
    ? "4G/WiFi"
    : "OFFLINE");

  await apiRequest("/api/telemetry/ping", {
    method: "POST",
    body: JSON.stringify({
      device_role: role,
      battery_pct: batteryPct,
      network_type: netType,
      latitude: lat,
      longitude: lon,
      location_label: loc,
      awake_status: status,
    }),
  });
  if (toast) toast(`Live ping sent (${batteryPct}% Bat, ${netType})`);
  if (refresh) await refresh();
}
