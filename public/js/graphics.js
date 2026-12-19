/**
 * Custom bespoke SVG illustrations, threat gauges, route corridors, compliance rings, and WAF shields.
 */

import { esc } from "./api.js";

export function heroEcosystemSvg() {
  return `
  <svg viewBox="0 0 560 410" width="100%" height="auto" role="img" aria-label="RakshaCareLink unified senior safety, rural referral, and OWASP security ecosystem">
    <defs>
      <linearGradient id="rcBg" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#e0f2fe"/>
        <stop offset="50%" stop-color="#f0fdfa"/>
        <stop offset="100%" stop-color="#fef2f2"/>
      </linearGradient>
      <linearGradient id="rcShield" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#1e3a8a"/>
        <stop offset="100%" stop-color="#0f766e"/>
      </linearGradient>
      <filter id="rcShadow" x="-15%" y="-15%" width="130%" height="140%">
        <feDropShadow dx="0" dy="10" stdDeviation="12" flood-color="#0f172a" flood-opacity="0.11"/>
      </filter>
    </defs>

    <rect x="14" y="14" width="532" height="382" rx="32" fill="url(#rcBg)"/>
    <circle cx="96" cy="94" r="56" fill="#bae6fd" opacity="0.45"/>
    <circle cx="468" cy="318" r="64" fill="#fecaca" opacity="0.45"/>

    <path d="M 145 145 C 235 55, 325 55, 415 145" fill="none" stroke="#0f766e" stroke-width="4.5" stroke-dasharray="9 6" stroke-linecap="round"/>
    <path d="M 415 265 C 325 345, 235 345, 145 265" fill="none" stroke="#1d4ed8" stroke-width="4" stroke-dasharray="8 6" stroke-linecap="round"/>

    <g transform="translate(174, 42)" filter="url(#rcShadow)">
      <rect width="212" height="40" rx="20" fill="#0f172a"/>
      <circle cx="22" cy="20" r="8" fill="#10b981"/>
      <text x="38" y="25" font-size="11.2" font-weight="800" fill="#ffffff" font-family="system-ui, sans-serif">OWASP WAF • SBAR • FHIR R4</text>
    </g>

    <g transform="translate(34, 118)" filter="url(#rcShadow)">
      <rect width="208" height="172" rx="22" fill="#ffffff"/>
      <path d="M40 20 L62 29 V45 C62 58 51 67 40 72 C29 67 18 58 18 45 V29 Z" fill="url(#rcShield)"/>
      <path d="M33 46 L38 51 L48 40" fill="none" stroke="#ffffff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
      <text x="74" y="42" font-size="14" font-weight="800" fill="#0f172a" font-family="system-ui, sans-serif">Raksha AI</text>
      <text x="74" y="59" font-size="11" fill="#475569" font-family="system-ui, sans-serif">Scam &amp; 112/1930</text>

      <rect x="16" y="84" width="176" height="34" rx="10" fill="#ffe4e6" stroke="#fda4af"/>
      <circle cx="32" cy="101" r="7" fill="#dc2626"/>
      <text x="46" y="105" font-size="11" font-weight="800" fill="#9f1239" font-family="system-ui, sans-serif">Fake ABHA Scam Stopped</text>

      <rect x="16" y="126" width="176" height="32" rx="10" fill="#eff6ff" stroke="#bfdbfe"/>
      <text x="26" y="146" font-size="11" font-weight="700" fill="#1e3a8a" font-family="system-ui, sans-serif">5s SOS • AES-256 Vault</text>
    </g>

    <g transform="translate(318, 118)" filter="url(#rcShadow)">
      <rect width="208" height="172" rx="22" fill="#ffffff"/>
      <rect x="18" y="22" width="44" height="44" rx="14" fill="#ccfbf1"/>
      <path d="M40 31 V57 M27 44 H53" stroke="#0f766e" stroke-width="5" stroke-linecap="round"/>
      <text x="72" y="42" font-size="14" font-weight="800" fill="#0f172a" font-family="system-ui, sans-serif">CareLink ER</text>
      <text x="72" y="59" font-size="11" fill="#475569" font-family="system-ui, sans-serif">108 Dispatch &amp; Beds</text>

      <rect x="16" y="84" width="176" height="34" rx="10" fill="#dcfce7" stroke="#86efac"/>
      <text x="26" y="105" font-size="11" font-weight="800" fill="#14532d" font-family="system-ui, sans-serif">ICU Bed Locked (30m Hold)</text>

      <rect x="16" y="126" width="176" height="32" rx="10" fill="#fef3c7" stroke="#fcd34d"/>
      <text x="26" y="146" font-size="11" font-weight="700" fill="#92400e" font-family="system-ui, sans-serif">MEWS Triage + Tier 1/2/3</text>
    </g>

    <g transform="translate(148, 326)" filter="url(#rcShadow)">
      <rect width="264" height="42" rx="21" fill="#ffffff" stroke="#cbd5e1"/>
      <circle cx="24" cy="21" r="8" fill="#2563eb"/>
      <text x="40" y="25" font-size="11.5" font-weight="800" fill="#0f172a" font-family="system-ui, sans-serif">Offline QR + 2G SMS + Tamper Audit</text>
    </g>
  </svg>
  `;
}

export function spotlightIconSvg(kind) {
  const map = {
    vault_2fa: `<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/><circle cx="12" cy="16" r="1.4" fill="currentColor"/></svg>`,
    scam_web: `<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 3.5v6c0 5.2-3.5 8.8-8 10.5-4.5-1.7-8-5.3-8-10.5v-6L12 3z"/><path d="M9 12l2 2 4-4"/></svg>`,
    sos_cover: `<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16.5v.5"/></svg>`,
    docs_vault: `<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H7a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7z"/><path d="M14 2v5h5"/><path d="M9 14h6M9 17h4"/></svg>`,
    hospital_er: `<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M12 8v8M8 12h8"/></svg>`,
    ice_ai: `<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="3"/><circle cx="9" cy="10.5" r="2"/><path d="M5.5 16c.8-2 2.1-2.8 3.5-2.8s2.7.8 3.5 2.8"/><path d="M15 9h3M15 13h3M15 16h2"/></svg>`,
  };
  return map[kind] || map.scam_web;
}

export function pillarIconSvg(kind) {
  const map = {
    scam: {
      bg: "#dbeafe",
      inner: `<path d="M32 12 L50 20 V34 C50 45 42 53 32 57 C22 53 14 45 14 34 V20 Z" fill="#1e3a8a"/><path d="M25 34 L30 39 L40 28" fill="none" stroke="#ffffff" stroke-width="3.5" stroke-linecap="round"/>`,
    },
    sos: {
      bg: "#ffe4e6",
      inner: `<circle cx="32" cy="32" r="18" fill="#dc2626"/><path d="M32 21 V43 M21 32 H43" stroke="#ffffff" stroke-width="4.5" stroke-linecap="round"/>`,
    },
    referral: {
      bg: "#ccfbf1",
      inner: `<rect x="14" y="20" width="36" height="24" rx="6" fill="#0f766e"/><path d="M20 32 H27 L30 25 L34 39 L37 32 H44" fill="none" stroke="#ffffff" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>`,
    },
    recovery: {
      bg: "#fef3c7",
      inner: `<rect x="18" y="16" width="28" height="32" rx="6" fill="#d97706"/><line x1="25" y1="26" x2="39" y2="26" stroke="#ffffff" stroke-width="3" stroke-linecap="round"/><line x1="25" y1="34" x2="39" y2="34" stroke="#ffffff" stroke-width="3" stroke-linecap="round"/>`,
    },
  };
  const cfg = map[kind] || map.scam;
  return `<svg viewBox="0 0 64 64" width="52" height="52" aria-hidden="true"><rect width="64" height="64" rx="16" fill="${cfg.bg}"/>${cfg.inner}</svg>`;
}

export function scamMeterSvg(score, verdict) {
  const s = Math.max(0, Math.min(100, Number(score) || 0));
  const color = verdict === "Scam" ? "#dc2626" : verdict === "Verify" ? "#d97706" : "#15803d";
  const angle = -90 + (s / 100) * 180;
  return `
    <svg viewBox="0 0 180 105" width="170" height="100" role="img" aria-label="Threat score ${s} out of 100 (${esc(verdict)})">
      <path d="M 20 88 A 70 70 0 0 1 160 88" fill="none" stroke="#e2e8f0" stroke-width="14" stroke-linecap="round"/>
      <path d="M 20 88 A 70 70 0 0 1 68 22" fill="none" stroke="#16a34a" stroke-width="14" stroke-linecap="round" opacity="0.35"/>
      <path d="M 68 22 A 70 70 0 0 1 112 22" fill="none" stroke="#d97706" stroke-width="14" opacity="0.35"/>
      <path d="M 112 22 A 70 70 0 0 1 160 88" fill="none" stroke="#dc2626" stroke-width="14" stroke-linecap="round" opacity="0.35"/>
      <g transform="translate(90, 88) rotate(${angle.toFixed(1)})">
        <line x1="0" y1="0" x2="0" y2="-56" stroke="${color}" stroke-width="4" stroke-linecap="round"/>
        <circle cx="0" cy="0" r="7" fill="#0f172a"/>
      </g>
      <text x="90" y="76" text-anchor="middle" font-size="14" font-weight="900" fill="${color}" font-family="system-ui, sans-serif">${s}/100</text>
    </svg>
  `;
}

export function routeCorridorSvg(fromClinic, toHospital, status, urgency) {
  const stages = ["Referred", "In Transit", "Arrived at ER", "Admitted / Treated", "Discharged Home"];
  const activeIdx = Math.max(0, stages.indexOf(status));
  const urgColor = urgency === "CRITICAL" ? "#dc2626" : urgency === "PRIORITY" ? "#d97706" : "#0f766e";

  return `
    <svg viewBox="0 0 640 120" width="100%" height="auto" role="img" aria-label="Referral progress from ${esc(fromClinic)} to ${esc(toHospital)}">
      <rect x="0" y="0" width="640" height="120" rx="16" fill="#f8fafc" stroke="#e2e8f0"/>
      <text x="20" y="24" font-size="12" font-weight="800" fill="#0f172a" font-family="system-ui, sans-serif">${esc(fromClinic)}</text>
      <text x="620" y="24" text-anchor="end" font-size="12" font-weight="800" fill="#1e3a8a" font-family="system-ui, sans-serif">${esc(toHospital)}</text>
      <line x1="64" y1="62" x2="576" y2="62" stroke="#cbd5e1" stroke-width="6" stroke-linecap="round"/>
      <line x1="64" y1="62" x2="${64 + activeIdx * 128}" y2="62" stroke="${urgColor}" stroke-width="6" stroke-linecap="round"/>
      ${stages
        .map((st, idx) => {
          const cx = 64 + idx * 128;
          const done = idx <= activeIdx;
          return `
            <circle cx="${cx}" cy="62" r="${idx === activeIdx ? 12 : 9}" fill="${done ? urgColor : "#ffffff"}" stroke="${done ? urgColor : "#94a3b8"}" stroke-width="3"/>
            <text x="${cx}" y="96" text-anchor="middle" font-size="10.5" font-weight="${idx === activeIdx ? "800" : "600"}" fill="${done ? "#0f172a" : "#64748b"}" font-family="system-ui, sans-serif">${esc(st)}</text>
          `;
        })
        .join("")}
    </svg>
  `;
}

export function complianceRingSvg(pct, zone) {
  const safe = Math.max(0, Math.min(100, Number(pct) || 0));
  const r = 34;
  const circ = 2 * Math.PI * r;
  const dash = (safe / 100) * circ;
  const color = zone === "GREEN" ? "#15803d" : zone === "YELLOW" ? "#d97706" : "#dc2626";
  return `
    <svg viewBox="0 0 92 92" width="84" height="84" role="img" aria-label="Adherence ${safe}% (${zone})">
      <circle cx="46" cy="46" r="${r}" fill="none" stroke="#e2e8f0" stroke-width="10"/>
      <circle cx="46" cy="46" r="${r}" fill="none" stroke="${color}" stroke-width="10"
        stroke-dasharray="${dash.toFixed(1)} ${circ.toFixed(1)}" stroke-linecap="round" transform="rotate(-90 46 46)"/>
      <text x="46" y="51" text-anchor="middle" font-size="17" font-weight="900" fill="#0f172a" font-family="system-ui, sans-serif">${safe}%</text>
    </svg>
  `;
}

export function securityShieldSvg(valid = true) {
  const color = valid ? "#10b981" : "#ef4444";
  return `
    <svg viewBox="0 0 72 72" width="60" height="60" aria-hidden="true">
      <path d="M36 6 L62 17 V35 C62 51 50 61 36 66 C22 61 10 51 10 35 V17 Z" fill="#0f172a" stroke="${color}" stroke-width="3"/>
      <path d="M26 36 L33 43 L47 28" fill="none" stroke="${color}" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
  `;
}

export function vitalsTrendSvg(vitalsHistory) {
  if (!vitalsHistory || !vitalsHistory.length) return "";
  const w = 360;
  const h = 118;
  const padX = 28;
  const padY = 18;
  const sysVals = vitalsHistory.map((v) => Number(v.systolic));
  const minV = Math.min(...sysVals, 95);
  const maxV = Math.max(...sysVals, 165);
  const span = Math.max(10, maxV - minV);
  const mapY = (v) => h - padY - ((v - minV) / span) * (h - padY * 2);

  const pts = vitalsHistory.map((v, i) => {
    const x = vitalsHistory.length === 1 ? w / 2 : padX + (i * (w - padX * 2)) / (vitalsHistory.length - 1);
    const y = mapY(Number(v.systolic));
    return { x, y, v };
  });
  const poly = pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const safeTop = mapY(140);
  const safeBot = mapY(100);

  return `
    <svg viewBox="0 0 ${w} ${h}" width="100%" height="118" role="img" aria-label="Post-discharge systolic blood pressure trend">
      <rect x="${padX - 6}" y="${Math.min(safeTop, safeBot).toFixed(1)}" width="${w - (padX - 6) * 2}" height="${Math.max(8, Math.abs(safeBot - safeTop)).toFixed(1)}" fill="#dcfce7" rx="6"/>
      <polyline fill="none" stroke="#1e3a8a" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round" points="${poly}"/>
      ${pts
        .map(
          (p) => `
          <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="5" fill="${p.v.escalation_zone === "RED" ? "#dc2626" : p.v.escalation_zone === "YELLOW" ? "#d97706" : "#0f766e"}" stroke="#fff" stroke-width="2">
            <title>${esc(p.v.recorded_at)}: BP ${esc(p.v.systolic)}/${esc(p.v.diastolic)}, SpO2 ${esc(p.v.spo2)}%</title>
          </circle>
          <text x="${p.x.toFixed(1)}" y="${Math.max(12, p.y - 8).toFixed(1)}" text-anchor="middle" font-size="10" font-weight="800" fill="#0f172a" font-family="system-ui, sans-serif">${esc(p.v.systolic)}/${esc(p.v.diastolic)}</text>
          <text x="${p.x.toFixed(1)}" y="${h - 3}" text-anchor="middle" font-size="9" fill="#64748b" font-family="system-ui, sans-serif">${esc(p.v.recorded_at.slice(5))}</text>
        `
        )
        .join("")}
    </svg>
  `;
}
