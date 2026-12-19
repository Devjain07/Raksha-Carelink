import {
  apiRequest,
  ensureCsrfToken,
  esc,
  flushOfflineQueue,
  getBackendMode,
  getCurrentSpaceId,
  getOfflineQueue,
  loadPairingQrSvg,
  onRealtimeBroadcast,
  purgePrivateBrowserCache,
  setCurrentSpaceId,
} from "./api.js";
import { initAssistantWidget } from "./assistant_view.js";
import { renderEmergencyView } from "./emergency_view.js";
import { renderHomeView } from "./home_view.js";
import { renderMonitorView, sendLiveDevicePing } from "./monitor_view.js";
import { renderRakshaView } from "./raksha_view.js";
import { renderRecoveryView } from "./recovery_view.js";
import { renderReferralView } from "./referral_view.js";
import { renderSecurityView } from "./security_view.js";
import { startGuidedTour } from "./tour_guide.js";
import { renderVaultView } from "./vault_view.js";
import {
  buildWorkspaceSpeechBrief,
  isSpeaking,
  onSpeechStateChange,
  speakText,
  stopSpeaking,
} from "./voice.js";

const root = document.getElementById("app-root");
const netBadge = document.getElementById("net-badge");
const wafPill = document.getElementById("waf-pill");
const rtClock = document.getElementById("rt-clock");
const btnSpace = document.getElementById("btn-space");
const btnAuth = document.getElementById("btn-auth");
const syncBanner = document.getElementById("sync-banner");
const toastBox = document.getElementById("toast-container");

let currentMode = new URLSearchParams(window.location.search).get("mode") || "home";
if (!["home", "monitor", "raksha", "referral", "recovery", "emergency", "vault", "security"].includes(currentMode)) {
  currentMode = "home";
}

const SAVED_PROFILES_KEY = "raksha_saved_profiles_v1";

function loadLocalSavedProfiles() {
  try {
    const raw = JSON.parse(localStorage.getItem(SAVED_PROFILES_KEY) || "[]");
    return Array.isArray(raw) ? raw : [];
  } catch {
    return [];
  }
}

function saveLocalSavedProfiles(list) {
  try {
    localStorage.setItem(SAVED_PROFILES_KEY, JSON.stringify((list || []).slice(0, 8)));
  } catch {
    // Ignore storage quota errors
  }
}

function profileInitials(name) {
  const parts = String(name || "U").trim().split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return String(parts[0] || "U").slice(0, 2).toUpperCase();
}

const PROFILE_CATEGORY_CATALOG = {
  all: { id: "all", label: "All Profiles", short: "All", color: "#0f172a", desc: "Every remembered account on this device" },
  senior: { id: "senior", label: "Senior / Elder", short: "Elder Care", color: "#1e3a8a", desc: "SOS, Scam Shield & daily meds" },
  caregiver: { id: "caregiver", label: "Family Caregiver", short: "Caregiver", color: "#0f766e", desc: "Live monitoring & bed dispatch" },
  clinician: { id: "clinician", label: "Doctor / Clinician", short: "Clinician", color: "#4338ca", desc: "SBAR referrals & FHIR R4" },
  personal: { id: "personal", label: "Individual Vault", short: "Personal", color: "#b45309", desc: "Private docs, bills & safety" },
  emergency_ice: { id: "emergency_ice", label: "Dependent / ICE", short: "Dependent ICE", color: "#be123c", desc: "High-alert allergies & ICE card" },
};
const SELECTABLE_CATEGORIES = ["senior", "caregiver", "clinician", "personal", "emergency_ice"];

function getCategoryMeta(catId) {
  return PROFILE_CATEGORY_CATALOG[catId] || PROFILE_CATEGORY_CATALOG.personal;
}

let currentLang = localStorage.getItem("rc_lang") || "en";
let currentBundle = null;
let authUser = null;
let rememberedProfiles = loadLocalSavedProfiles();
let selectedSavedUsername = rememberedProfiles[0]?.username || "";
let activeSavedCategoryFilter = "all";
let selectedRegCategory = "personal";
let activeAuthTab = "login";
let latestRecoveryCode = "";
let latestTotpSetup = null;
let pendingPreAuthToken = "";
let sosTimer = null;
let autoBeaconTimer = null;
let pollCounter = 0;
let lastAlertSignature = "";
let sirenState = null;

function maskedKey(kind) {
  return `raksha_masked_${kind}_v1_${getCurrentSpaceId()}`;
}

function getMaskedIds(kind) {
  try {
    return JSON.parse(sessionStorage.getItem(maskedKey(kind)) || "[]").map(Number);
  } catch {
    return [];
  }
}

function addMaskedId(kind, id) {
  const next = [...new Set([...getMaskedIds(kind), Number(id)])];
  try {
    sessionStorage.setItem(maskedKey(kind), JSON.stringify(next));
  } catch {
    // Ignore storage error
  }
}

function isSirenActive() {
  return Boolean(sirenState);
}

function toggleSiren() {
  if (sirenState) {
    clearInterval(sirenState.timer);
    try { sirenState.osc.stop(); } catch {}
    try { sirenState.ctx.close(); } catch {}
    sirenState = null;
    toast("Distress siren stopped.");
    renderCurrentView();
    return false;
  }
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) {
      toast("Audio siren unavailable on this browser.");
      return false;
    }
    const audioCtx = new AudioCtx();
    const osc = audioCtx.createOscillator();
    const gain = audioCtx.createGain();
    osc.type = "sawtooth";
    osc.frequency.setValueAtTime(840, audioCtx.currentTime);
    gain.gain.setValueAtTime(0.16, audioCtx.currentTime);
    osc.connect(gain);
    gain.connect(audioCtx.destination);
    osc.start();
    let high = false;
    const timer = setInterval(() => {
      high = !high;
      try {
        osc.frequency.setValueAtTime(high ? 1180 : 840, audioCtx.currentTime);
      } catch {}
    }, 320);
    sirenState = { ctx: audioCtx, osc, timer };
    toast("Loud distress siren active! Tap again to stop.");
    renderCurrentView();
    return true;
  } catch {
    toast("Tap again to allow audio siren.");
    return false;
  }
}

function toast(msg) {
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = msg;
  toastBox.appendChild(el);
  setTimeout(() => el.remove(), 3600);
}

function updateNetStatus() {
  const online = navigator.onLine;
  const mode = getBackendMode();
  netBadge.textContent = online
    ? mode === "cloud"
      ? "Cloud Live"
      : "Live Standalone"
    : "Offline Mode";
  netBadge.className = `status-pill ${online ? "online" : "offline"}`;
  if (wafPill) {
    wafPill.textContent = mode === "cloud" ? "WAF + CSP Active" : "Client Shield Active";
  }

  const q = getOfflineQueue().length;
  if (!online || q > 0 || currentBundle?._offlineCached) {
    syncBanner.classList.remove("hidden");
    syncBanner.textContent = !online
      ? `Offline Mode Active — First-Aid, Medical ID & QR remain accessible (${q} queued action(s)).`
      : q > 0
      ? `Syncing ${q} queued offline action(s)...`
      : "Viewing offline cached snapshot.";
  } else {
    syncBanner.classList.add("hidden");
  }
}

function updateSpaceBadge() {
  const spaceId = currentBundle?.workspace_id || getCurrentSpaceId();
  if (btnSpace) {
    btnSpace.textContent = authUser ? `Vault: ${spaceId}` : `Space: ${spaceId}`;
  }
  if (btnAuth) {
    if (authUser) {
      const cat = getCategoryMeta(authUser.account_category);
      btnAuth.textContent = authUser.totp_enabled
        ? `2FA [${cat.short}]: ${authUser.display_name}`
        : `Setup 2FA [${cat.short}]: ${authUser.display_name}`;
    } else {
      btnAuth.textContent = "Private Profiles";
    }
    btnAuth.classList.toggle("active", Boolean(authUser));
  }
}

function playAlertChime(title, bodyText) {
  if (localStorage.getItem("rc_live_alerts") !== "1") return;
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (AudioCtx) {
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(880, ctx.currentTime);
      gain.gain.setValueAtTime(0.08, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.35);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.35);
    }
  } catch {
    // Ignore autoplay restriction
  }
  try {
    if ("Notification" in window && Notification.permission === "granted") {
      new Notification(title, { body: bodyText });
    }
  } catch {
    // Ignore
  }
}

function checkLiveAlerts(bundle) {
  const masked = getMaskedIds("sos");
  const activeSos = (bundle.sos_events || []).filter((s) => s.active && !masked.includes(s.id) && !s.silent_mode).length;
  const duressSos = (bundle.sos_events || []).filter((s) => s.active && s.duress_triggered && !masked.includes(s.id)).length;
  const redVitals = (bundle.recovery_vitals || []).filter((v) => v.escalation_zone === "RED").length;
  const highScams = (bundle.scam_scans || []).filter((s) => s.verdict === "Scam" && !s.reported_1930).length;
  const sig = `${activeSos}:${duressSos}:${redVitals}:${highScams}`;
  if (lastAlertSignature && sig !== lastAlertSignature && (activeSos > 0 || duressSos > 0 || redVitals > 0 || highScams > 0)) {
    playAlertChime(
      "RakshaCareLink Live Alert",
      `Active SOS: ${activeSos + duressSos} | RED Vitals: ${redVitals} | Unfiled Scams: ${highScams}`
    );
  }
  lastAlertSignature = sig;
}

function startRealtimeTelemetry() {
  const tickClock = () => {
    if (rtClock) {
      rtClock.textContent = new Date().toLocaleTimeString([], { hour12: false });
    }
  };
  tickClock();
  setInterval(tickClock, 1000);

  onRealtimeBroadcast(() => {
    refresh({ skipRender: false });
  });

  // Fast 5s polling on Live Monitor tab; 15s polling on other workspaces when user is not typing
  setInterval(() => {
    const armed = (currentBundle?.safety_checkins || []).find((c) => c.status === "ARMED");
    if (armed && new Date(armed.expires_at).getTime() <= Date.now()) {
      apiRequest("/api/sos/checkin-evaluate", { method: "POST", body: "{}" })
        .then(() => refresh({ skipRender: false }))
        .catch(() => {});
      return;
    }
    pollCounter += 1;
    const isMonitor = currentMode === "monitor";
    if (!isMonitor && pollCounter % 3 !== 0) return;
    const tag = document.activeElement?.tagName;
    if (navigator.onLine && tag !== "INPUT" && tag !== "TEXTAREA" && tag !== "SELECT") {
      refresh({ skipRender: false });
    }
  }, 5000);
}

function toggleAutoBeacon(getRole, getLoc) {
  if (autoBeaconTimer) {
    clearInterval(autoBeaconTimer);
    autoBeaconTimer = null;
    return false;
  }
  const role = typeof getRole === "function" ? getRole() : "Senior Phone";
  const loc = typeof getLoc === "function" ? getLoc() : "Home";
  sendLiveDevicePing({ role, status: "Auto-Beacon Active", loc, refresh });
  autoBeaconTimer = setInterval(() => {
    const curRole = typeof getRole === "function" ? getRole() : role;
    const curLoc = typeof getLoc === "function" ? getLoc() : loc;
    sendLiveDevicePing({ role: curRole, status: "Auto-Beacon Active", loc: curLoc, refresh });
  }, 30000);
  return true;
}

function isAutoBeaconEnabled() {
  return Boolean(autoBeaconTimer);
}

function setMode(mode) {
  currentMode = mode;
  document.querySelectorAll(".nav-pill, .mobile-dock-btn").forEach((b) => {
    b.classList.toggle("active", b.getAttribute("data-mode") === mode);
  });
  window.scrollTo({ top: 0, behavior: "smooth" });
  return renderCurrentView();
}

function getTourCtx() {
  return {
    lang: currentLang,
    mode: currentMode,
    toast,
    setMode,
    openAuthModal,
    openWorkspaceModal,
  };
}

async function renderCurrentView() {
  if (!currentBundle) return;
  const ctx = {
    lang: currentLang,
    authUser,
    toast,
    setMode,
    refresh,
    openSosCountdown,
    triggerSilentSos,
    toggleSiren,
    isSirenActive,
    getMaskedSosIds: () => getMaskedIds("sos"),
    maskSosId: (id) => addMaskedId("sos", id),
    getMaskedHoldIds: () => getMaskedIds("hold"),
    maskHoldId: (id) => addMaskedId("hold", id),
    openProfileModal,
    openWorkspaceModal,
    openAuthModal,
    onAuthUpdated: (u) => {
      authUser = u;
      updateSpaceBadge();
    },
    startGuidedTour: (opts = {}) => startGuidedTour({ getCtx: getTourCtx, ...opts }),
    toggleAutoBeacon,
    isAutoBeaconEnabled,
  };

  if (currentMode === "home") renderHomeView(root, currentBundle, ctx);
  else if (currentMode === "monitor") await renderMonitorView(root, currentBundle, ctx);
  else if (currentMode === "raksha") renderRakshaView(root, currentBundle, ctx);
  else if (currentMode === "referral") await renderReferralView(root, currentBundle, ctx);
  else if (currentMode === "recovery") renderRecoveryView(root, currentBundle, ctx);
  else if (currentMode === "vault") await renderVaultView(root, currentBundle, ctx);
  else if (currentMode === "security") await renderSecurityView(root, currentBundle, ctx);
  else await renderEmergencyView(root, currentBundle, ctx);
}

function upsertRememberedProfile(user, hasRememberedPassword = null) {
  if (!user?.username) return;
  const uname = String(user.username).toLowerCase();
  const prev = rememberedProfiles.find((p) => p.username === uname);
  const entry = {
    username: uname,
    display_name: user.display_name || user.username,
    account_category: PROFILE_CATEGORY_CATALOG[user.account_category] ? user.account_category : (prev?.account_category || "personal"),
    avatar_color: user.avatar_color || "#163b84",
    totp_enabled: Boolean(user.totp_enabled),
    has_remembered_password: hasRememberedPassword !== null ? Boolean(hasRememberedPassword) : Boolean(prev?.has_remembered_password),
    storage_folder: user.storage_folder || "",
    last_login_at: user.last_login_at || new Date().toISOString(),
  };
  rememberedProfiles = [entry, ...rememberedProfiles.filter((p) => p.username !== entry.username)].slice(0, 8);
  selectedSavedUsername = entry.username;
  saveLocalSavedProfiles(rememberedProfiles);
}

function removeLocalSavedProfile(username) {
  const clean = String(username || "").trim().toLowerCase();
  rememberedProfiles = rememberedProfiles.filter((p) => p.username !== clean);
  if (selectedSavedUsername === clean) {
    selectedSavedUsername = rememberedProfiles[0]?.username || "";
  }
  saveLocalSavedProfiles(rememberedProfiles);
}

async function syncAuthSession() {
  try {
    const me = await apiRequest("/api/auth/me");
    if (Array.isArray(me?.remembered_profiles)) {
      const serverList = me.remembered_profiles;
      const serverNames = new Set(serverList.map((p) => p.username));
      const extras = rememberedProfiles.filter((p) => !serverNames.has(p.username));
      rememberedProfiles = [...serverList, ...extras].slice(0, 8);
      saveLocalSavedProfiles(rememberedProfiles);
      if (!selectedSavedUsername && rememberedProfiles.length) {
        selectedSavedUsername = rememberedProfiles[0].username;
      }
    }
    if (me?.authenticated && me.user) {
      authUser = me.user;
      setCurrentSpaceId(me.user.space_id);
      if (rememberedProfiles.some((p) => p.username === me.user.username)) {
        upsertRememberedProfile(me.user);
      }
    } else {
      authUser = null;
      if (getCurrentSpaceId().startsWith("USR-")) {
        setCurrentSpaceId("DEMO-INDIA");
      }
    }
  } catch {
    authUser = null;
  }
  updateSpaceBadge();
}

async function refresh(options = {}) {
  try {
    currentBundle = await apiRequest("/api/bundle");
    updateNetStatus();
    updateSpaceBadge();
    checkLiveAlerts(currentBundle);
    if (!options.skipRender) {
      await renderCurrentView();
    }
  } catch (err) {
    if (err.status === 403 && getCurrentSpaceId().startsWith("USR-")) {
      const old = getCurrentSpaceId();
      purgePrivateBrowserCache(old);
      authUser = null;
      setCurrentSpaceId("DEMO-INDIA");
      updateSpaceBadge();
      toast("Private profile locked — please sign in to unlock.");
      currentBundle = await apiRequest("/api/bundle");
      if (!options.skipRender) await renderCurrentView();
      return;
    }
    root.innerHTML = `<div class="alert-banner danger">Failed to load RakshaCareLink: ${esc(err.message)}</div>`;
  }
}

async function triggerSilentSos() {
  let lat = null;
  let lon = null;
  try {
    if (navigator.geolocation) {
      const pos = await new Promise((resolve, reject) =>
        navigator.geolocation.getCurrentPosition(resolve, reject, { timeout: 2000 })
      );
      lat = pos.coords.latitude;
      lon = pos.coords.longitude;
    }
  } catch {
    // Fallback cleanly without GPS
  }
  await apiRequest("/api/sos", {
    method: "POST",
    body: JSON.stringify({
      trigger_source: "Silent Covert SOS",
      silent_mode: true,
      latitude: lat,
      longitude: lon,
      location_label: currentBundle?.profile?.village_or_city || "Home",
    }),
  });
  toast("Silent covert SOS transmitted to family monitor.");
  await refresh();
}

async function dispatchSos() {
  clearInterval(sosTimer);
  document.getElementById("sos-modal").classList.add("hidden");

  let lat = null;
  let lon = null;
  try {
    if (navigator.geolocation) {
      const pos = await new Promise((resolve, reject) =>
        navigator.geolocation.getCurrentPosition(resolve, reject, { timeout: 2500 })
      );
      lat = pos.coords.latitude;
      lon = pos.coords.longitude;
    }
  } catch {
    // Fallback cleanly without GPS
  }

  const silentDefault = Boolean(currentBundle?.sos_security?.silent_default);
  await apiRequest("/api/sos", {
    method: "POST",
    body: JSON.stringify({
      trigger_source: silentDefault ? "Silent SOS Countdown" : "5-Second SOS Countdown",
      silent_mode: silentDefault,
      latitude: lat,
      longitude: lon,
      location_label: currentBundle?.profile?.village_or_city || "Home",
    }),
  });
  if (!silentDefault) {
    speakText("Emergency SOS alert activated. Offline SMS ready to share.");
  }
  toast(silentDefault ? "Silent SOS activated!" : "SOS Alert Activated!");
  await refresh();
}

function openSosCountdown() {
  const modal = document.getElementById("sos-modal");
  const numEl = document.getElementById("sos-countdown");
  const pinBox = document.getElementById("sos-cancel-pin-box");
  const pinInp = document.getElementById("sos-cancel-pin");
  const pinRequired = Boolean(currentBundle?.sos_security?.pin_lock_enabled);
  if (pinBox && pinInp) {
    pinInp.value = "";
    pinBox.classList.toggle("hidden", !pinRequired);
  }
  let count = 5;
  numEl.textContent = String(count);
  modal.classList.remove("hidden");
  clearInterval(sosTimer);
  sosTimer = setInterval(() => {
    count -= 1;
    if (count <= 0) {
      dispatchSos();
    } else {
      numEl.textContent = String(count);
    }
  }, 1000);
}

function openProfileModal() {
  const p = currentBundle?.profile;
  if (p) {
    document.getElementById("p-name").value = p.full_name || "";
    document.getElementById("p-age").value = p.age || 65;
    document.getElementById("p-blood").value = p.blood_group || "";
    document.getElementById("p-abha").value = p.abha_id || "";
    document.getElementById("p-loc").value = p.village_or_city || "";
    document.getElementById("p-allergies").value = (p.allergies || []).join(", ");
    document.getElementById("p-conds").value = (p.chronic_conditions || []).join(", ");
    document.getElementById("p-ice-name").value = p.trusted_contacts?.[0]?.name || "";
    document.getElementById("p-ice-phone").value = p.trusted_contacts?.[0]?.phone || "";
    document.getElementById("p-note").value = p.emergency_note || "";
  }
  document.getElementById("profile-modal").classList.remove("hidden");
}

function openWorkspaceModal() {
  const spaceId = getCurrentSpaceId();
  if (spaceId.startsWith("USR-")) {
    openAuthModal();
    toast("Personal USR-* profiles are strictly private to your account.");
    return;
  }
  document.getElementById("ws-join-code").value = spaceId === "DEMO-INDIA" ? "" : spaceId;
  document.getElementById("ws-share-link").value = `${window.location.origin}/?space=${encodeURIComponent(spaceId)}`;
  document.getElementById("workspace-modal").classList.remove("hidden");
  loadPairingQrSvg(spaceId).then((svg) => {
    const box = document.getElementById("ws-qr-box");
    if (box) box.innerHTML = svg;
  });
}

function renderCategoryPicker(containerEl, activeCatId, onPick) {
  if (!containerEl) return;
  containerEl.innerHTML = SELECTABLE_CATEGORIES.map((cid) => {
    const meta = getCategoryMeta(cid);
    const active = cid === activeCatId;
    return `
      <button class="auth-cat-option ${active ? "active" : ""}" data-cat-opt="${esc(cid)}" style="--cat-color:${esc(meta.color)};" type="button">
        <div class="auth-cat-option-title">
          <span class="auth-cat-dot" style="color:${esc(meta.color)};"></span>
          <span>${esc(meta.label)}</span>
        </div>
        <div class="auth-cat-option-sub">${esc(meta.desc)}</div>
      </button>
    `;
  }).join("");
  containerEl.querySelectorAll("[data-cat-opt]").forEach((btn) => {
    btn.addEventListener("click", () => {
      onPick(btn.getAttribute("data-cat-opt") || "personal");
    });
  });
}

function switchAuthTab(tabName) {
  activeAuthTab = ["login", "register", "recover"].includes(tabName) ? tabName : "login";
  const map = {
    login: ["btn-auth-tab-login", "auth-pane-login"],
    register: ["btn-auth-tab-register", "auth-pane-register"],
    recover: ["btn-auth-tab-recover", "auth-pane-recover"],
  };
  Object.entries(map).forEach(([name, [btnId, paneId]]) => {
    const active = name === activeAuthTab;
    const btn = document.getElementById(btnId);
    const pane = document.getElementById(paneId);
    if (btn) {
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    }
    if (pane) pane.classList.toggle("hidden", !active);
  });
  if (activeAuthTab === "register") {
    renderCategoryPicker(document.getElementById("auth-reg-cat-picker"), selectedRegCategory, (cid) => {
      selectedRegCategory = cid;
      switchAuthTab("register");
    });
  }
}

function renderGuestLoginPanel() {
  const wrap = document.getElementById("auth-saved-wrap");
  const filtersEl = document.getElementById("auth-cat-filters");
  const listEl = document.getElementById("auth-saved-list");
  const banner = document.getElementById("auth-selected-user-banner");
  const userRow = document.getElementById("auth-login-user-row");
  const userInp = document.getElementById("auth-login-user");
  const passRow = document.getElementById("auth-login-pass-row");
  const savedPwPill = document.getElementById("auth-saved-pw-pill");

  if (!rememberedProfiles.length) {
    selectedSavedUsername = "";
    wrap?.classList.add("hidden");
    banner?.classList.add("hidden");
    userRow?.classList.remove("hidden");
    savedPwPill?.classList.add("hidden");
    passRow?.classList.remove("hidden");
    return;
  }

  wrap?.classList.remove("hidden");
  const visibleProfiles =
    activeSavedCategoryFilter === "all"
      ? rememberedProfiles
      : rememberedProfiles.filter((p) => (p.account_category || "personal") === activeSavedCategoryFilter);

  if (filtersEl) {
    const keys = ["all", ...SELECTABLE_CATEGORIES];
    filtersEl.innerHTML = keys
      .map((cid) => {
        const meta = getCategoryMeta(cid);
        const count =
          cid === "all"
            ? rememberedProfiles.length
            : rememberedProfiles.filter((p) => (p.account_category || "personal") === cid).length;
        const active = cid === activeSavedCategoryFilter;
        return `
          <button class="auth-cat-chip ${active ? "active" : ""}" data-cat-filter="${esc(cid)}" style="--cat-color:${esc(meta.color)};" type="button">
            <span class="auth-cat-dot" style="${active ? "color:#fff;" : `color:${esc(meta.color)};`}"></span>
            <span>${esc(meta.short)} (${count})</span>
          </button>
        `;
      })
      .join("");
    filtersEl.querySelectorAll("[data-cat-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeSavedCategoryFilter = btn.getAttribute("data-cat-filter") || "all";
        const pool =
          activeSavedCategoryFilter === "all"
            ? rememberedProfiles
            : rememberedProfiles.filter((p) => (p.account_category || "personal") === activeSavedCategoryFilter);
        if (pool.length && !pool.some((p) => p.username === selectedSavedUsername)) {
          selectedSavedUsername = pool[0].username;
        }
        renderGuestLoginPanel();
      });
    });
  }

  if (!selectedSavedUsername && visibleProfiles.length && userInp?.dataset?.manual !== "1") {
    selectedSavedUsername = visibleProfiles[0].username;
  }

  if (listEl) {
    if (!visibleProfiles.length) {
      const catMeta = getCategoryMeta(activeSavedCategoryFilter);
      listEl.innerHTML = `
        <div class="card" style="grid-column:1 / -1;margin:0;padding:0.85rem;text-align:center;background:var(--surface-alt);">
          <div class="muted" style="font-size:0.84rem;margin-bottom:0.45rem;">No saved <strong>${esc(catMeta.label)}</strong> profile on this device yet.</div>
          <button id="btn-auth-create-cat-empty" class="btn btn-teal" style="padding:0.35rem 0.85rem;font-size:0.8rem;min-height:34px;" type="button">+ Create ${esc(catMeta.short)} Profile</button>
        </div>
      `;
      document.getElementById("btn-auth-create-cat-empty")?.addEventListener("click", () => {
        if (SELECTABLE_CATEGORIES.includes(activeSavedCategoryFilter)) {
          selectedRegCategory = activeSavedCategoryFilter;
        }
        switchAuthTab("register");
      });
    } else {
      listEl.innerHTML = visibleProfiles
        .map((p) => {
          const catMeta = getCategoryMeta(p.account_category);
          return `
            <div class="auth-saved-card ${p.username === selectedSavedUsername ? "selected" : ""}" data-select-saved="${esc(p.username)}" style="--cat-color:${esc(catMeta.color)};" role="button" tabindex="0">
              <div class="auth-avatar-wrap">
                <div class="auth-avatar" style="background:${esc(p.avatar_color || catMeta.color)};">${esc(profileInitials(p.display_name || p.username))}</div>
                ${p.totp_enabled ? `<span class="auth-2fa-dot" title="Microsoft Authenticator 2FA Active">✓</span>` : ""}
              </div>
              <div style="flex:1;min-width:0;">
                <span class="auth-cat-badge" style="background:${esc(catMeta.color)};">${esc(catMeta.short)}</span>
                <div style="font-weight:800;font-size:0.86rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(p.display_name || p.username)}</div>
                <div class="muted" style="font-size:0.73rem;">@${esc(p.username)} • ${p.has_remembered_password ? "Pw Saved + 2FA" : "2FA Required"}</div>
              </div>
              <button class="auth-forget-btn" data-forget-saved="${esc(p.username)}" type="button" title="Forget profile from this device">×</button>
            </div>
          `;
        })
        .join("");

      listEl.querySelectorAll("[data-select-saved]").forEach((card) => {
        const pick = () => {
          selectedSavedUsername = card.getAttribute("data-select-saved") || "";
          if (userInp) delete userInp.dataset.manual;
          if (passRow) delete passRow.dataset.manualPw;
          pendingPreAuthToken = "";
          document.getElementById("auth-2fa-login-qr-wrap")?.classList.add("hidden");
          document.getElementById("btn-auth-login-2fa")?.classList.add("hidden");
          renderGuestLoginPanel();
          const chosenNow = rememberedProfiles.find((x) => x.username === selectedSavedUsername);
          if (chosenNow?.has_remembered_password) document.getElementById("auth-login-totp")?.focus();
          else document.getElementById("auth-login-pass")?.focus();
        };
        card.addEventListener("click", pick);
        card.addEventListener("keydown", (e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            pick();
          }
        });
      });

      listEl.querySelectorAll("[data-forget-saved]").forEach((btn) => {
        btn.addEventListener("click", async (e) => {
          e.stopPropagation();
          const uname = btn.getAttribute("data-forget-saved") || "";
          removeLocalSavedProfile(uname);
          try {
            await apiRequest("/api/auth/remembered/forget", {
              method: "POST",
              body: JSON.stringify({ username: uname }),
            });
          } catch {
            // Proceed locally if offline
          }
          renderGuestLoginPanel();
          toast(`Removed @${uname} from quick login list (server permanent folder preserved).`);
        });
      });
    }
  }

  const chosen = rememberedProfiles.find((p) => p.username === selectedSavedUsername);
  if (chosen && banner && userRow && userInp) {
    const catMeta = getCategoryMeta(chosen.account_category);
    userInp.value = chosen.username;
    userRow.classList.add("hidden");
    banner.classList.remove("hidden");
    banner.style.borderColor = catMeta.color;
    const av = document.getElementById("auth-selected-avatar");
    const nm = document.getElementById("auth-selected-name");
    const sb = document.getElementById("auth-selected-sub");
    if (av) {
      av.style.background = chosen.avatar_color || catMeta.color;
      av.textContent = profileInitials(chosen.display_name || chosen.username);
    }
    if (nm) nm.innerHTML = `${esc(chosen.display_name || chosen.username)} <span class="auth-cat-badge" style="background:${esc(catMeta.color)};margin-left:0.3rem;">${esc(catMeta.label)}</span>`;
    if (sb) {
      sb.textContent = chosen.has_remembered_password
        ? `@${chosen.username} • Saved password ready — enter 6-digit Microsoft Authenticator 2FA code`
        : `@${chosen.username} • Enter BOTH password and 6-digit 2FA code`;
    }
    const useSavedPwUi = Boolean(chosen.has_remembered_password && passRow?.dataset?.manualPw !== "1");
    savedPwPill?.classList.toggle("hidden", !useSavedPwUi);
    passRow?.classList.toggle("hidden", useSavedPwUi);
  } else {
    banner?.classList.add("hidden");
    userRow?.classList.remove("hidden");
    savedPwPill?.classList.add("hidden");
    passRow?.classList.remove("hidden");
  }
}

function openAuthModal() {
  const guestPanel = document.getElementById("auth-guest-panel");
  const signedPanel = document.getElementById("auth-signed-in-panel");
  const summaryEl = document.getElementById("auth-user-summary");
  const recBox = document.getElementById("auth-recovery-reveal");
  const recText = document.getElementById("auth-recovery-code-text");
  const folderEl = document.getElementById("auth-perm-folder-path");

  if (authUser) {
    guestPanel.classList.add("hidden");
    signedPanel.classList.remove("hidden");
    const has2fa = Boolean(authUser.totp_enabled);
    const catMeta = getCategoryMeta(authUser.account_category);
    const heroAv = document.getElementById("auth-hero-avatar");
    const heroNm = document.getElementById("auth-hero-name");
    const heroPill = document.getElementById("auth-hero-cat-pill");
    if (heroAv) {
      heroAv.style.background = authUser.avatar_color || catMeta.color;
      heroAv.textContent = profileInitials(authUser.display_name || authUser.username);
    }
    if (heroNm) heroNm.textContent = authUser.display_name || authUser.username;
    if (heroPill) {
      heroPill.style.background = catMeta.color;
      heroPill.textContent = catMeta.label;
    }
    summaryEl.innerHTML = `@${esc(authUser.username)} • Vault <code>${esc(authUser.space_id)}</code> • Security: <strong>${has2fa ? "Password + 2FA 100% ACTIVE ✓" : "2FA Activation Pending"}</strong>`;
    if (folderEl) {
      folderEl.textContent = authUser.storage_folder || `data/permanent_profiles/${authUser.username}`;
    }

    renderCategoryPicker(document.getElementById("auth-signed-cat-picker"), authUser.account_category || "personal", async (nextCat) => {
      try {
        const res = await apiRequest("/api/auth/profile-category", {
          method: "POST",
          body: JSON.stringify({ account_category: nextCat }),
        });
        authUser = res.user;
        if (rememberedProfiles.some((p) => p.username === res.user.username)) {
          upsertRememberedProfile(res.user);
        }
        updateSpaceBadge();
        toast(`Profile category updated to ${getCategoryMeta(nextCat).label}!`);
        openAuthModal();
        if (currentMode === "home") renderCurrentView();
      } catch (err) {
        toast(err.message);
      }
    });
    const statusLine = document.getElementById("auth-2fa-status-line");
    const bannerEl = document.getElementById("auth-2fa-mandatory-banner");
    const setupBox = document.getElementById("auth-2fa-setup-controls");
    const disBox = document.getElementById("auth-2fa-disable-controls");
    const qrPanel = document.getElementById("auth-2fa-qr-panel");
    const qrBox = document.getElementById("auth-2fa-qr-box");
    const secTxt = document.getElementById("auth-2fa-secret-txt");
    if (statusLine) {
      statusLine.textContent = has2fa
        ? "Status: Microsoft Authenticator 2FA is ACTIVE — every sign-in requires BOTH Password and 2FA."
        : "Status: Microsoft Authenticator 2FA pending — scan the QR below and confirm your 6-digit code now.";
    }
    if (bannerEl) bannerEl.classList.toggle("hidden", has2fa);
    if (setupBox) setupBox.classList.remove("hidden");
    if (disBox) disBox.classList.toggle("hidden", !has2fa);
    if (!has2fa && latestTotpSetup && qrPanel && qrBox) {
      qrPanel.classList.remove("hidden");
      qrBox.innerHTML = latestTotpSetup.qr_svg || "";
      if (secTxt) secTxt.textContent = latestTotpSetup.secret_manual || "";
    }
    if (latestRecoveryCode) {
      recBox.classList.remove("hidden");
      recText.textContent = latestRecoveryCode;
    } else {
      recBox.classList.add("hidden");
    }
  } else {
    guestPanel.classList.remove("hidden");
    signedPanel.classList.add("hidden");
    switchAuthTab(activeAuthTab);
    renderGuestLoginPanel();
    document.getElementById("btn-auth-login-2fa")?.classList.toggle("hidden", !pendingPreAuthToken);
  }
  document.getElementById("auth-modal").classList.remove("hidden");
  if (!authUser && activeAuthTab === "login") {
    setTimeout(() => {
      const chosen = rememberedProfiles.find((p) => p.username === selectedSavedUsername);
      if (chosen?.has_remembered_password) document.getElementById("auth-login-totp")?.focus();
      else if (selectedSavedUsername) document.getElementById("auth-login-pass")?.focus();
      else document.getElementById("auth-login-user")?.focus();
    }, 40);
  }
}

function setupControls() {
  document.getElementById("brand-home").addEventListener("click", () => setMode("home"));
  document.querySelectorAll(".nav-pill, .mobile-dock-btn").forEach((b) => {
    b.addEventListener("click", () => setMode(b.getAttribute("data-mode")));
  });
  if (btnSpace) {
    btnSpace.addEventListener("click", openWorkspaceModal);
  }
  if (btnAuth) {
    btnAuth.addEventListener("click", openAuthModal);
  }
  document.getElementById("btn-close-auth")?.addEventListener("click", () => {
    document.getElementById("auth-modal").classList.add("hidden");
  });
  document.getElementById("btn-close-auth-2")?.addEventListener("click", () => {
    document.getElementById("auth-modal").classList.add("hidden");
  });

  const regPassEl = document.getElementById("auth-reg-pass");
  const pwMeterEl = document.getElementById("auth-pw-meter");
  if (regPassEl && pwMeterEl) {
    regPassEl.addEventListener("input", () => {
      const v = regPassEl.value;
      const ok = v.length >= 8 && /[A-Za-z]/.test(v) && /[\d\W_]/.test(v);
      pwMeterEl.textContent = !v
        ? "Strength: Enter 8+ chars with letters & numbers"
        : ok
        ? "Strength: Strong PBKDF2-ready password ✓"
        : "Strength: Weak — use 8+ chars with letters AND a number/symbol";
      pwMeterEl.style.color = ok ? "var(--ok)" : "var(--danger)";
    });
  }

  document.getElementById("btn-auth-tab-login")?.addEventListener("click", () => switchAuthTab("login"));
  document.getElementById("btn-auth-tab-register")?.addEventListener("click", () => switchAuthTab("register"));
  document.getElementById("btn-auth-tab-recover")?.addEventListener("click", () => switchAuthTab("recover"));

  const useAnotherAccount = () => {
    selectedSavedUsername = "";
    pendingPreAuthToken = "";
    const inp = document.getElementById("auth-login-user");
    const passRow = document.getElementById("auth-login-pass-row");
    if (inp) {
      inp.dataset.manual = "1";
      inp.value = "";
    }
    if (passRow) delete passRow.dataset.manualPw;
    document.getElementById("auth-2fa-login-qr-wrap")?.classList.add("hidden");
    document.getElementById("btn-auth-login-2fa")?.classList.add("hidden");
    renderGuestLoginPanel();
    inp?.focus();
  };
  document.getElementById("btn-auth-use-another")?.addEventListener("click", useAnotherAccount);
  document.getElementById("btn-auth-switch-account")?.addEventListener("click", useAnotherAccount);

  document.getElementById("btn-auth-type-pw")?.addEventListener("click", () => {
    const passRow = document.getElementById("auth-login-pass-row");
    if (passRow) passRow.dataset.manualPw = "1";
    renderGuestLoginPanel();
    document.getElementById("auth-login-pass")?.focus();
  });

  document.getElementById("btn-auth-clear-saved-pw")?.addEventListener("click", async () => {
    const uname = selectedSavedUsername || document.getElementById("auth-login-user")?.value.trim();
    if (!uname) return;
    try {
      await apiRequest("/api/auth/remembered/forget", {
        method: "POST",
        body: JSON.stringify({ username: uname, only_password: true }),
      });
    } catch {
      // Ignore network issues
    }
    rememberedProfiles = rememberedProfiles.map((p) =>
      p.username === uname ? { ...p, has_remembered_password: false } : p
    );
    saveLocalSavedProfiles(rememberedProfiles);
    renderGuestLoginPanel();
    toast(`Cleared saved password for @${uname}.`);
  });

  const handleLoginSubmit = async () => {
    const rememberDevice = document.getElementById("auth-login-remember")?.checked ?? true;
    const uname = (document.getElementById("auth-login-user")?.value.trim() || selectedSavedUsername || "").toLowerCase();
    const rawPw = document.getElementById("auth-login-pass")?.value || "";
    const totpCode = document.getElementById("auth-login-totp")?.value.trim() || "";
    const passRow = document.getElementById("auth-login-pass-row");
    const chosen = rememberedProfiles.find((p) => p.username === uname);
    const useSavedPw = Boolean(!rawPw && chosen?.has_remembered_password && passRow?.dataset?.manualPw !== "1");

    if (pendingPreAuthToken && totpCode) {
      document.getElementById("btn-auth-login-2fa")?.click();
      return;
    }

    try {
      const res = await apiRequest("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: uname,
          password: rawPw,
          use_saved_password: useSavedPw,
          totp_code: totpCode,
          remember_device: rememberDevice,
          remember_password: rememberDevice,
        }),
      });
      if (res.requires_2fa && res.pre_auth_token) {
        pendingPreAuthToken = res.pre_auth_token;
        document.getElementById("btn-auth-login-2fa")?.classList.remove("hidden");
        const qrWrap = document.getElementById("auth-2fa-login-qr-wrap");
        const qrBox = document.getElementById("auth-2fa-login-qr-box");
        const secTxt = document.getElementById("auth-2fa-login-secret-txt");
        if (res.totp_setup && qrWrap && qrBox) {
          qrWrap.classList.remove("hidden");
          qrBox.innerHTML = res.totp_setup.qr_svg || "";
          if (secTxt) secTxt.textContent = res.totp_setup.secret_manual || "";
        } else {
          qrWrap?.classList.add("hidden");
        }
        document.getElementById("auth-login-totp")?.focus();
        toast(res.message || "Password verified! Enter your 6-digit Microsoft Authenticator code.");
        return;
      }
      pendingPreAuthToken = "";
      authUser = res.user;
      latestRecoveryCode = "";
      if (rememberDevice) upsertRememberedProfile(res.user, rememberDevice);
      else removeLocalSavedProfile(res.user.username);
      setCurrentSpaceId(res.user.space_id);
      if (passRow) delete passRow.dataset.manualPw;
      document.getElementById("auth-login-pass").value = "";
      document.getElementById("auth-login-totp").value = "";
      document.getElementById("auth-2fa-login-qr-wrap")?.classList.add("hidden");
      document.getElementById("btn-auth-login-2fa")?.classList.add("hidden");
      document.getElementById("auth-modal").classList.add("hidden");
      toast(`Welcome back, ${res.user.display_name}! (Password + 2FA verified)`);
      await refresh();
    } catch (err) {
      toast(err.message);
    }
  };

  document.getElementById("auth-pane-login")?.addEventListener("submit", (e) => {
    e.preventDefault();
    handleLoginSubmit();
  });

  document.getElementById("auth-login-totp")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      if (pendingPreAuthToken) document.getElementById("btn-auth-login-2fa")?.click();
      else handleLoginSubmit();
    }
  });

  const handleRegisterSubmit = async () => {
    const rememberDevice = document.getElementById("auth-reg-remember")?.checked ?? true;
    try {
      const res = await apiRequest("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({
          username: document.getElementById("auth-reg-user").value.trim(),
          full_name: document.getElementById("auth-reg-name").value.trim(),
          password: document.getElementById("auth-reg-pass").value,
          age: Number(document.getElementById("auth-reg-age").value || 35),
          blood_group: document.getElementById("auth-reg-blood").value.trim() || "O+",
          village_or_city: document.getElementById("auth-reg-loc").value.trim() || "India",
          caregiver_phone: document.getElementById("auth-reg-phone").value.trim(),
          account_category: selectedRegCategory,
          remember_device: rememberDevice,
          remember_password: rememberDevice,
        }),
      });
      authUser = res.user;
      latestRecoveryCode = res.recovery_code || "";
      latestTotpSetup = res.totp_setup || null;
      if (rememberDevice) upsertRememberedProfile(res.user, rememberDevice);
      else removeLocalSavedProfile(res.user.username);
      setCurrentSpaceId(res.user.space_id);
      toast(
        latestTotpSetup
          ? "Profile saved! Scan Microsoft Authenticator QR below — both Password & 2FA protect future logins."
          : "Isolated private profile saved to permanent folder!"
      );
      openAuthModal();
      await refresh();
    } catch (err) {
      toast(err.message);
    }
  };

  document.getElementById("auth-pane-register")?.addEventListener("submit", (e) => {
    e.preventDefault();
    handleRegisterSubmit();
  });

  document.getElementById("btn-auth-login-2fa")?.addEventListener("click", async () => {
    const totp_code = document.getElementById("auth-login-totp")?.value.trim() || "";
    const rememberDevice = document.getElementById("auth-login-remember")?.checked ?? true;
    if (!pendingPreAuthToken || !totp_code) {
      toast("Enter the 6-digit code from Microsoft Authenticator.");
      return;
    }
    try {
      const res = await apiRequest("/api/auth/login-2fa", {
        method: "POST",
        body: JSON.stringify({
          pre_auth_token: pendingPreAuthToken,
          totp_code,
          remember_device: rememberDevice,
          remember_password: rememberDevice,
        }),
      });
      pendingPreAuthToken = "";
      authUser = res.user;
      latestRecoveryCode = "";
      if (rememberDevice) upsertRememberedProfile(res.user, rememberDevice);
      else removeLocalSavedProfile(res.user.username);
      setCurrentSpaceId(res.user.space_id);
      const passRow = document.getElementById("auth-login-pass-row");
      if (passRow) delete passRow.dataset.manualPw;
      document.getElementById("auth-login-pass").value = "";
      document.getElementById("auth-login-totp").value = "";
      document.getElementById("auth-2fa-login-qr-wrap")?.classList.add("hidden");
      document.getElementById("btn-auth-login-2fa")?.classList.add("hidden");
      document.getElementById("auth-modal").classList.add("hidden");
      toast(`Welcome back, ${res.user.display_name}! (Password + 2FA verified)`);
      await refresh();
    } catch (err) {
      toast(err.message);
    }
  });

  document.getElementById("btn-auth-goto-vault")?.addEventListener("click", () => {
    document.getElementById("auth-modal").classList.add("hidden");
    setMode("vault");
  });
  document.getElementById("btn-auth-goto-ice")?.addEventListener("click", () => {
    document.getElementById("auth-modal").classList.add("hidden");
    setMode("emergency");
  });

  document.getElementById("btn-auth-clear-pw-device")?.addEventListener("click", async () => {
    if (!authUser?.username) return;
    try {
      await apiRequest("/api/auth/remembered/forget", {
        method: "POST",
        body: JSON.stringify({ username: authUser.username, only_password: true }),
      });
    } catch {
      // Ignore network issues
    }
    rememberedProfiles = rememberedProfiles.map((p) =>
      p.username === authUser.username ? { ...p, has_remembered_password: false } : p
    );
    saveLocalSavedProfiles(rememberedProfiles);
    toast(`Cleared saved password on this device for @${authUser.username}.`);
  });

  document.getElementById("btn-auth-save-pc-folder")?.addEventListener("click", async () => {
    try {
      const backup = await apiRequest("/api/auth/profile-backup");
      const filename = backup.download_filename || `${authUser?.username || "profile"}-raksha-permanent-profile.json`;
      const content = JSON.stringify(backup, null, 2);
      if (typeof window.showDirectoryPicker === "function") {
        try {
          const dirHandle = await window.showDirectoryPicker({ mode: "readwrite" });
          const fileHandle = await dirHandle.getFileHandle(filename, { create: true });
          const writable = await fileHandle.createWritable();
          await writable.write(content);
          await writable.close();
          toast(`Encrypted profile copy saved directly inside selected PC folder (${filename})!`);
          return;
        } catch (fsErr) {
          if (fsErr?.name === "AbortError") return;
        }
      }
      const blob = new Blob([content], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
      toast(`Downloaded encrypted permanent profile backup (${filename}).`);
    } catch (err) {
      toast(err.message);
    }
  });

  document.getElementById("btn-auth-forget-device")?.addEventListener("click", async () => {
    if (!authUser?.username) return;
    removeLocalSavedProfile(authUser.username);
    try {
      await apiRequest("/api/auth/remembered/forget", {
        method: "POST",
        body: JSON.stringify({ username: authUser.username }),
      });
    } catch {
      // Ignore network errors
    }
    toast(`Removed @${authUser.username} from quick login list (your server permanent folder remains safely stored).`);
  });

  document.getElementById("btn-auth-2fa-setup")?.addEventListener("click", async () => {
    const pw = document.getElementById("auth-2fa-pw")?.value || "";
    if (!pw) {
      toast("Enter your current password to setup 2FA.");
      return;
    }
    try {
      const res = await apiRequest("/api/auth/2fa/setup", {
        method: "POST",
        body: JSON.stringify({ password: pw }),
      });
      latestTotpSetup = { qr_svg: res.qr_svg || "", secret_manual: res.secret_manual || "" };
      document.getElementById("auth-2fa-qr-panel")?.classList.remove("hidden");
      const qrBox = document.getElementById("auth-2fa-qr-box");
      if (qrBox) qrBox.innerHTML = res.qr_svg || "";
      const secTxt = document.getElementById("auth-2fa-secret-txt");
      if (secTxt) secTxt.textContent = res.secret_manual || "";
      toast("Scan the QR code in Microsoft Authenticator and enter the 6-digit code.");
    } catch (err) {
      toast(err.message);
    }
  });

  document.getElementById("btn-auth-2fa-copy-secret")?.addEventListener("click", async () => {
    const sec = document.getElementById("auth-2fa-secret-txt")?.textContent?.trim() || "";
    if (!sec) return;
    try {
      await navigator.clipboard.writeText(sec);
      toast("Microsoft Authenticator setup key copied!");
    } catch {
      toast(`Manual key: ${sec}`);
    }
  });

  document.getElementById("btn-auth-2fa-confirm")?.addEventListener("click", async () => {
    const code = document.getElementById("auth-2fa-confirm-code")?.value.trim() || "";
    if (!code) {
      toast("Enter the 6-digit Microsoft Authenticator code.");
      return;
    }
    try {
      const res = await apiRequest("/api/auth/2fa/confirm", {
        method: "POST",
        body: JSON.stringify({ totp_code: code }),
      });
      authUser = res.user;
      latestTotpSetup = null;
      if (rememberedProfiles.some((p) => p.username === res.user.username)) {
        upsertRememberedProfile(res.user);
      }
      document.getElementById("auth-2fa-pw").value = "";
      document.getElementById("auth-2fa-confirm-code").value = "";
      document.getElementById("auth-2fa-qr-panel")?.classList.add("hidden");
      toast(res.message || "Microsoft Authenticator 2FA active! Nobody can sign in without your code.");
      openAuthModal();
      await refresh();
    } catch (err) {
      toast(err.message);
    }
  });

  document.getElementById("btn-auth-logout")?.addEventListener("click", async () => {
    const oldSpace = getCurrentSpaceId();
    try {
      await apiRequest("/api/auth/logout", { method: "POST", body: "{}" });
    } catch {
      // Proceed with local lock even offline
    }
    purgePrivateBrowserCache(oldSpace);
    authUser = null;
    latestRecoveryCode = "";
    latestTotpSetup = null;
    pendingPreAuthToken = "";
    const passRow = document.getElementById("auth-login-pass-row");
    if (passRow) delete passRow.dataset.manualPw;
    document.getElementById("auth-login-totp").value = "";
    document.getElementById("auth-2fa-login-qr-wrap")?.classList.add("hidden");
    document.getElementById("btn-auth-login-2fa")?.classList.add("hidden");
    setCurrentSpaceId("DEMO-INDIA");
    document.getElementById("auth-modal").classList.add("hidden");
    toast("Private profile locked & cache cleared. Saved credential stays protected by mandatory 2FA.");
    await refresh();
  });

  document.getElementById("btn-auth-recover")?.addEventListener("click", async () => {
    const recUser = document.getElementById("auth-rec-user").value.trim().toLowerCase();
    try {
      const res = await apiRequest("/api/auth/recover", {
        method: "POST",
        body: JSON.stringify({
          username: recUser,
          recovery_code: document.getElementById("auth-rec-code").value.trim(),
          new_password: document.getElementById("auth-rec-newpass").value,
        }),
      });
      rememberedProfiles = rememberedProfiles.map((p) =>
        p.username === recUser ? { ...p, has_remembered_password: false } : p
      );
      saveLocalSavedProfiles(rememberedProfiles);
      toast(`Password reset! New recovery code: ${res.recovery_code}`);
      document.getElementById("auth-rec-newpass").value = "";
    } catch (err) {
      toast(err.message);
    }
  });

  document.getElementById("btn-auth-chgpw")?.addEventListener("click", async () => {
    try {
      const res = await apiRequest("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({
          current_password: document.getElementById("auth-chg-cur").value,
          new_password: document.getElementById("auth-chg-new").value,
        }),
      });
      if (authUser?.username) {
        rememberedProfiles = rememberedProfiles.map((p) =>
          p.username === authUser.username ? { ...p, has_remembered_password: false } : p
        );
        saveLocalSavedProfiles(rememberedProfiles);
      }
      document.getElementById("auth-chg-cur").value = "";
      document.getElementById("auth-chg-new").value = "";
      toast(res.message || "Password updated!");
    } catch (err) {
      toast(err.message);
    }
  });
  document.getElementById("btn-close-ws").addEventListener("click", () => {
    document.getElementById("workspace-modal").classList.add("hidden");
  });
  document.getElementById("btn-copy-ws").addEventListener("click", async () => {
    const inp = document.getElementById("ws-share-link");
    try {
      await navigator.clipboard.writeText(inp.value);
      toast("Workspace invite link copied!");
    } catch {
      inp.select();
      toast("Select & copy the workspace link.");
    }
  });
  document.getElementById("btn-create-ws").addEventListener("click", async () => {
    const created = await apiRequest("/api/workspaces/create", {
      method: "POST",
      body: JSON.stringify({
        space_id: document.getElementById("ws-custom-code").value.trim(),
        full_name: document.getElementById("ws-elder-name").value.trim(),
        village_or_city: document.getElementById("ws-village").value.trim(),
        caregiver_phone: document.getElementById("ws-care-phone").value.trim(),
      }),
    });
    const nextCode = setCurrentSpaceId(created.workspace_id);
    document.getElementById("workspace-modal").classList.add("hidden");
    toast(`Private workspace ${nextCode} activated!`);
    await refresh();
  });
  document.getElementById("btn-join-ws").addEventListener("click", async () => {
    const raw = document.getElementById("ws-join-code").value.trim();
    if (!raw) {
      toast("Enter a 3-24 character workspace code first.");
      return;
    }
    const nextCode = setCurrentSpaceId(raw);
    document.getElementById("workspace-modal").classList.add("hidden");
    toast(`Joined workspace ${nextCode}`);
    await refresh();
  });
  document.getElementById("btn-demo-ws").addEventListener("click", async () => {
    setCurrentSpaceId("DEMO-INDIA");
    document.getElementById("workspace-modal").classList.add("hidden");
    toast("Switched back to DEMO-INDIA");
    await refresh();
  });

  const btnLang = document.getElementById("btn-lang");
  const btnTour = document.getElementById("btn-tour");
  const syncLang = () => {
    btnLang.textContent = currentLang === "hi" ? "हिन्दी Active" : "EN / हिन्दी";
    btnLang.classList.toggle("active", currentLang === "hi");
    if (btnTour) btnTour.textContent = currentLang === "hi" ? "ऐप गाइड" : "Guide Me";
  };
  const setLang = (lang) => {
    currentLang = lang === "hi" ? "hi" : "en";
    localStorage.setItem("rc_lang", currentLang);
    syncLang();
    renderCurrentView();
  };
  syncLang();
  btnLang.addEventListener("click", () => setLang(currentLang === "en" ? "hi" : "en"));
  if (btnTour) {
    btnTour.addEventListener("click", () => startGuidedTour({ getCtx: getTourCtx }));
  }

  const btnFont = document.getElementById("btn-font");
  const setFontXl = (enable) => {
    document.body.classList.toggle("font-xl", Boolean(enable));
    btnFont.classList.toggle("active", Boolean(enable));
    localStorage.setItem("rc_font", enable ? "1" : "0");
  };
  btnFont.addEventListener("click", () => setFontXl(!document.body.classList.contains("font-xl")));
  if (localStorage.getItem("rc_font") === "1") setFontXl(true);

  const btnContrast = document.getElementById("btn-contrast");
  const setContrast = (enable) => {
    document.body.classList.toggle("high-contrast", Boolean(enable));
    btnContrast.classList.toggle("active", Boolean(enable));
    localStorage.setItem("rc_contrast", enable ? "1" : "0");
  };
  btnContrast.addEventListener("click", () => setContrast(!document.body.classList.contains("high-contrast")));
  if (localStorage.getItem("rc_contrast") === "1") setContrast(true);

  const btnRead = document.getElementById("btn-read");
  const readCurrentScreen = () => {
    if (!currentBundle) return;
    const brief = buildWorkspaceSpeechBrief(currentBundle, currentMode, currentLang);
    speakText(brief, currentLang === "hi" ? "hi-IN" : "en-IN");
  };
  onSpeechStateChange((speaking) => {
    if (!btnRead) return;
    btnRead.textContent = speaking ? "Stop Reading" : "Read Aloud";
    btnRead.classList.toggle("active", speaking);
  });
  btnRead.addEventListener("click", () => {
    if (isSpeaking()) {
      stopSpeaking();
      return;
    }
    readCurrentScreen();
  });

  initAssistantWidget(() => ({
    lang: currentLang,
    mode: currentMode,
    toast,
    setMode,
    refresh,
    setLang,
    setFontXl,
    setContrast,
    readCurrentScreen,
    openSosCountdown,
    openProfileModal,
    openWorkspaceModal,
    startGuidedTour: (opts = {}) => startGuidedTour({ getCtx: getTourCtx, ...opts }),
    maskSosId: (id) => addMaskedId("sos", id),
    setSiren: (enable) => {
      if (Boolean(enable) !== isSirenActive()) toggleSiren();
    },
    sendHeartbeatNow: () =>
      sendLiveDevicePing({
        role: `Senior Phone (${currentBundle?.profile?.full_name || "Patient"})`,
        status: "Awake & Safe",
        loc: currentBundle?.profile?.village_or_city || "Home",
        toast,
        refresh,
      }),
  }));

  document.getElementById("btn-cancel-sos").addEventListener("click", async () => {
    const pinRequired = Boolean(currentBundle?.sos_security?.pin_lock_enabled);
    if (!pinRequired) {
      clearInterval(sosTimer);
      document.getElementById("sos-modal").classList.add("hidden");
      toast("SOS cancelled safely.");
      return;
    }
    const pin = document.getElementById("sos-cancel-pin")?.value.trim() || "";
    try {
      const res = await apiRequest("/api/sos/cancel-countdown", {
        method: "POST",
        body: JSON.stringify({ pin }),
      });
      clearInterval(sosTimer);
      document.getElementById("sos-modal").classList.add("hidden");
      toast("SOS cancelled safely.");
      if (res.duress_silent && res.sos_id) {
        addMaskedId("sos", res.sos_id);
      }
      await refresh();
    } catch (err) {
      toast(err.message);
    }
  });
  document.getElementById("btn-send-sos-now").addEventListener("click", dispatchSos);

  document.getElementById("btn-customize").addEventListener("click", openProfileModal);
  document.getElementById("btn-close-profile").addEventListener("click", () => {
    document.getElementById("profile-modal").classList.add("hidden");
  });

  document.getElementById("btn-save-profile").addEventListener("click", async () => {
    const existing = currentBundle?.profile?.trusted_contacts || [];
    const primary = {
      ...(existing[0] || { relation: "Primary Family Contact" }),
      name: document.getElementById("p-ice-name").value.trim() || "Family Contact",
      phone: document.getElementById("p-ice-phone").value.trim() || "+91-98765-43210",
    };
    await apiRequest("/api/profile", {
      method: "PATCH",
      body: JSON.stringify({
        full_name: document.getElementById("p-name").value.trim(),
        age: Number(document.getElementById("p-age").value || 65),
        blood_group: document.getElementById("p-blood").value.trim(),
        abha_id: document.getElementById("p-abha").value.trim(),
        village_or_city: document.getElementById("p-loc").value.trim(),
        allergies: document.getElementById("p-allergies").value.split(",").map((s) => s.trim()).filter(Boolean),
        chronic_conditions: document.getElementById("p-conds").value.split(",").map((s) => s.trim()).filter(Boolean),
        trusted_contacts: [primary, ...existing.slice(1)],
        emergency_note: document.getElementById("p-note").value.trim(),
      }),
    });
    document.getElementById("profile-modal").classList.add("hidden");
    toast("Profile updated!");
    await refresh();
  });

  window.addEventListener("online", async () => {
    updateNetStatus();
    const n = await flushOfflineQueue();
    if (n > 0) toast(`Synced ${n} offline item(s).`);
    await refresh();
  });
  window.addEventListener("offline", updateNetStatus);

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }
}

setupControls();
ensureCsrfToken().catch(() => {});
setMode(currentMode);
syncAuthSession().then(() => refresh());
startRealtimeTelemetry();
