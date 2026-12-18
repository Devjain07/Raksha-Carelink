/**
 * Hybrid Vercel Cloud API + Offline/Standalone Client Engine with BroadcastChannel real-time sync.
 */

import { generateQrSvgClient } from "./qr_client.js";
import { handleStandaloneRequest } from "./standalone_engine.js";

const CACHE_KEY = "raksha_carelink_bundle_v3";
const QUEUE_KEY = "raksha_carelink_queue_v3";
const ICE_QR_KEY = "raksha_carelink_ice_qr_v3";
const SPACE_KEY = "raksha_carelink_space_v3";

let cachedCsrfToken = "";
let backendMode = "cloud"; // "cloud" | "standalone"
const rtChannel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("raksha_carelink_rt") : null;

export function sanitizeSpaceId(raw) {
  if (!raw) return "DEMO-INDIA";
  const cleaned = String(raw).trim().toUpperCase().replace(/[^A-Z0-9\-]/g, "").slice(0, 24);
  return cleaned.length >= 3 ? cleaned : "DEMO-INDIA";
}

export function getCurrentSpaceId() {
  try {
    const urlSpace = new URLSearchParams(window.location.search).get("space");
    if (urlSpace) {
      const safe = sanitizeSpaceId(urlSpace);
      localStorage.setItem(SPACE_KEY, safe);
      return safe;
    }
    const stored = localStorage.getItem(SPACE_KEY);
    return sanitizeSpaceId(stored);
  } catch {
    return "DEMO-INDIA";
  }
}

export function purgePrivateBrowserCache(spaceId) {
  try {
    const safe = sanitizeSpaceId(spaceId);
    if (safe.startsWith("USR-")) {
      localStorage.removeItem(`${CACHE_KEY}_${safe}`);
      localStorage.removeItem(`${ICE_QR_KEY}_${safe}`);
      localStorage.removeItem(`${QUEUE_KEY}_${safe}`);
      sessionStorage.removeItem(`raksha_masked_sos_v1_${safe}`);
      sessionStorage.removeItem(`raksha_masked_hold_v1_${safe}`);
    }
  } catch {
    // Ignore storage error
  }
}

export function setCurrentSpaceId(raw) {
  const safe = sanitizeSpaceId(raw);
  try {
    localStorage.setItem(SPACE_KEY, safe);
    const url = new URL(window.location.href);
    if (safe === "DEMO-INDIA" || safe.startsWith("USR-")) url.searchParams.delete("space");
    else url.searchParams.set("space", safe);
    window.history.replaceState({}, "", url.toString());
  } catch {
    // Ignore history error
  }
  return safe;
}

export function getBackendMode() {
  return backendMode;
}

export function onRealtimeBroadcast(cb) {
  if (rtChannel) {
    rtChannel.onmessage = () => cb();
  }
}

export function esc(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function getOfflineQueue() {
  try {
    const key = `${QUEUE_KEY}_${getCurrentSpaceId()}`;
    return JSON.parse(localStorage.getItem(key) || "[]");
  } catch {
    return [];
  }
}

function saveQueue(items) {
  const key = `${QUEUE_KEY}_${getCurrentSpaceId()}`;
  localStorage.setItem(key, JSON.stringify(items));
}

function withSpaceParam(path, spaceId) {
  if (!path.startsWith("/api/") || path.includes("space=")) return path;
  const sep = path.includes("?") ? "&" : "?";
  return `${path}${sep}space=${encodeURIComponent(spaceId)}`;
}

export async function ensureCsrfToken(force = false) {
  if (cachedCsrfToken && !force) return cachedCsrfToken;
  try {
    const resp = await fetch("/api/security/csrf", { credentials: "same-origin" });
    if (resp.ok) {
      const data = await resp.json();
      cachedCsrfToken = data.csrf_token || "";
      backendMode = "cloud";
    }
  } catch {
    backendMode = "standalone";
  }
  return cachedCsrfToken;
}

export async function apiRequest(path, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const spaceId = sanitizeSpaceId(options.spaceId || getCurrentSpaceId());
  const scopedPath = withSpaceParam(path, spaceId);
  const headers = {
    "Content-Type": "application/json",
    "X-Workspace-ID": spaceId,
    ...(options.headers || {}),
  };
  let parsedBody = null;
  if (options.body) {
    try {
      parsedBody = JSON.parse(options.body);
    } catch {
      parsedBody = null;
    }
  }

  try {
    if (method !== "GET" && !options._skipCsrf) {
      const tok = await ensureCsrfToken();
      if (tok) headers["X-CSRF-Token"] = tok;
    }

    let resp = await fetch(scopedPath, { ...options, method, headers, credentials: "same-origin" });
    if (resp.status === 403 && method !== "GET" && !options._skipCsrf) {
      const checkClone = await resp.clone().json().catch(() => ({}));
      if (String(checkClone.error || "").includes("CSRF")) {
        const refreshedTok = await ensureCsrfToken(true);
        if (refreshedTok) {
          headers["X-CSRF-Token"] = refreshedTok;
          resp = await fetch(scopedPath, { ...options, method, headers, credentials: "same-origin" });
        }
      }
    }

    const ctype = resp.headers.get("Content-Type") || "";
    if (!ctype.includes("application/json") && resp.status >= 404) {
      // Static-only host returned HTML 404 for /api/* -> delegate to standalone JS engine
      backendMode = "standalone";
      const out = handleStandaloneRequest(scopedPath, method, parsedBody, spaceId);
      if (method !== "GET" && rtChannel) rtChannel.postMessage({ path: scopedPath, spaceId });
      return out;
    }

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const err = new Error(data.error || `HTTP ${resp.status}`);
      err.status = resp.status;
      err.payload = data;
      throw err;
    }

    backendMode = "cloud";
    if (path === "/api/bundle" && method === "GET" && !spaceId.startsWith("USR-")) {
      localStorage.setItem(`${CACHE_KEY}_${spaceId}`, JSON.stringify(data));
    }
    if (method !== "GET" && rtChannel) {
      rtChannel.postMessage({ path: scopedPath, spaceId });
    }
    return data;
  } catch (err) {
    if (err.status) {
      throw err;
    }
    // Network offline or backend unavailable -> run full local JS engine seamlessly
    backendMode = "standalone";
    const result = handleStandaloneRequest(scopedPath, method, parsedBody, spaceId);
    if (method !== "GET") {
      if (!navigator.onLine) {
        const q = getOfflineQueue();
        q.push({ path: scopedPath, method, body: options.body || null, queuedAt: new Date().toISOString() });
        saveQueue(q);
      }
      if (rtChannel) rtChannel.postMessage({ path: scopedPath, spaceId });
    }
    return result;
  }
}

export async function flushOfflineQueue() {
  if (!navigator.onLine) return 0;
  const queue = getOfflineQueue();
  if (!queue.length) return 0;
  const csrf = await ensureCsrfToken();
  const spaceId = getCurrentSpaceId();
  const remaining = [];
  let flushed = 0;
  for (const item of queue) {
    try {
      const resp = await fetch(item.path, {
        method: item.method,
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf,
          "X-Workspace-ID": spaceId,
        },
        body: item.body,
        credentials: "same-origin",
      });
      if (resp.ok) flushed += 1;
      else remaining.push(item);
    } catch {
      remaining.push(item);
    }
  }
  saveQueue(remaining);
  return flushed;
}

export async function loadIceQrSvg() {
  const spaceId = getCurrentSpaceId();
  const cacheKey = `${ICE_QR_KEY}_${spaceId}`;
  try {
    const resp = await fetch(withSpaceParam("/api/ice-qr.svg", spaceId), {
      headers: { "X-Workspace-ID": spaceId },
    });
    if (resp.ok && (resp.headers.get("Content-Type") || "").includes("svg")) {
      const svg = await resp.text();
      localStorage.setItem(cacheKey, svg);
      return svg;
    }
  } catch {
    // Fallback to pure-JS QR generator
  }
  const cached = localStorage.getItem(cacheKey);
  if (cached) return cached;
  return handleStandaloneRequest("/api/ice-qr.svg", "GET", null, spaceId);
}

export async function loadReferralQrSvg(referral) {
  if (!referral) return "";
  const spaceId = getCurrentSpaceId();
  try {
    const resp = await fetch(withSpaceParam(`/api/referrals/qr.svg?code=${encodeURIComponent(referral.referral_code)}`, spaceId), {
      headers: { "X-Workspace-ID": spaceId },
    });
    if (resp.ok && (resp.headers.get("Content-Type") || "").includes("svg")) {
      return await resp.text();
    }
  } catch {
    // Fallback to client QR SVG
  }
  return generateQrSvgClient(referral.sms_token || referral.referral_code);
}

export async function loadPairingQrSvg(spaceId = getCurrentSpaceId()) {
  const safe = sanitizeSpaceId(spaceId);
  try {
    const resp = await fetch(`/api/pairing-qr.svg?space=${encodeURIComponent(safe)}`, {
      headers: { "X-Workspace-ID": safe },
    });
    if (resp.ok && (resp.headers.get("Content-Type") || "").includes("svg")) {
      return await resp.text();
    }
  } catch {
    // Fallback to local origin pairing link
  }
  const url = `${window.location.origin}/?space=${encodeURIComponent(safe)}`;
  return generateQrSvgClient(url);
}
