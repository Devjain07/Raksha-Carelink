/**
 * Upgraded Natural Voice Engine (Web Speech API) for clear, human-sounding Read Aloud
 * and bilingual English/Hindi voice dictation.
 */

const VOICE_PREF_KEY = "raksha_voice_prefs_v1";

let activeQueue = [];
let activeSpeaking = false;
let currentUtterance = null;
let activeAudioEl = null;
let cloudTtsSupported = false;
const listeners = new Set();

export function setCloudTtsAvailable(available) {
  cloudTtsSupported = Boolean(available);
}

function notifyState() {
  for (const cb of listeners) {
    try {
      cb(activeSpeaking);
    } catch {
      // Ignore listener errors
    }
  }
}

export function onSpeechStateChange(cb) {
  listeners.add(cb);
  return () => listeners.delete(cb);
}

export function isSpeaking() {
  return activeSpeaking;
}

export function getVoicePrefs() {
  try {
    return {
      rate: 0.97,
      pitch: 1.05,
      vocalTone: "warm",
      genderPref: "female",
      voiceName: "",
      ...JSON.parse(localStorage.getItem(VOICE_PREF_KEY) || "{}"),
    };
  } catch {
    return { rate: 0.97, pitch: 1.05, vocalTone: "warm", genderPref: "female", voiceName: "" };
  }
}

export function saveVoicePrefs(partial) {
  const next = { ...getVoicePrefs(), ...partial };
  try {
    localStorage.setItem(VOICE_PREF_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage error
  }
  return next;
}

function getLoadedVoices() {
  if (typeof window === "undefined" || !("speechSynthesis" in window)) return [];
  return window.speechSynthesis.getVoices() || [];
}

function scoreVoice(voice, targetLang) {
  const name = (voice.name || "").toLowerCase();
  const vLang = (voice.lang || "").toLowerCase().replace("_", "-");
  const want = (targetLang || "en-IN").toLowerCase().replace("_", "-");
  const baseWant = want.split("-")[0];
  let score = 0;

  if (vLang === want) score += 60;
  else if (vLang.startsWith(`${baseWant}-`) || vLang === baseWant) score += 38;
  else if (baseWant === "en" && vLang.startsWith("en")) score += 25;
  else return -100;

  // Strongly prefer neural / natural / Google / Microsoft Online voices
  if (name.includes("natural") || name.includes("neural") || name.includes("wavenet")) score += 130;
  if (name.includes("online")) score += 45;
  if (name.includes("google")) score += 90;
  if (!voice.localService) score += 25;

  // Strongly prioritize studio conversational female voices matching warm human cadence
  const studioAntigravityVoices = [
    "ava", "aria", "jenny", "neerja", "swara", "sonia", "samantha", "google uk english female", "google us english",
  ];
  const femaleNaturalNames = [
    "neerja", "swara", "heera", "veena", "lekha", "kalpana", "aditi", "kajal", "raveena", "shreya", "ananya",
    "aria", "jenny", "sonia", "libby", "ava", "emma", "michelle", "clara", "natasha", "victoria", "allison",
    "samantha", "karen", "serena", "tessa", "moira", "fiona", "zira", "susan", "female",
  ];
  const maleNames = [
    "prabhat", "madhur", "hemant", "rishi", "ravi", "david", "mark", "guy", "george",
    "daniel", "ryan", "christopher", "eric", "steffan", "liam", "brian", "andrew", "roger", "james", "male",
  ];
  if (studioAntigravityVoices.some((p) => name.includes(p))) score += 60;
  if (femaleNaturalNames.some((p) => name.includes(p))) score += 125;
  if (maleNames.some((m) => name.includes(m))) score -= 220;
  if (baseWant === "hi" && name.includes("google")) score += 65; // Google हिन्दी default is female

  // Penalize legacy robotic synthesizers
  if (name.includes("espeak") || name.includes("festival") || name.includes("mbrola") || name.includes("pico")) score -= 200;
  if (voice.default) score += 4;

  return score;
}

export function pickBestVoice(lang = "en-IN") {
  const voices = getLoadedVoices();
  if (!voices.length) return null;

  const prefs = getVoicePrefs();
  if (prefs.voiceName) {
    const chosen = voices.find((v) => v.name === prefs.voiceName);
    if (chosen && (chosen.lang || "").toLowerCase().startsWith(lang.split("-")[0].toLowerCase())) {
      return chosen;
    }
  }

  let best = null;
  let bestScore = -Infinity;
  for (const v of voices) {
    const s = scoreVoice(v, lang);
    if (s > bestScore) {
      bestScore = s;
      best = v;
    }
  }
  return best;
}

export function listVoicesForLang(lang = "en-IN") {
  const base = lang.split("-")[0].toLowerCase();
  return getLoadedVoices()
    .filter((v) => (v.lang || "").toLowerCase().startsWith(base))
    .sort((a, b) => scoreVoice(b, lang) - scoreVoice(a, lang));
}

export function humanizeSpeechText(rawText, lang = "en-IN") {
  let txt = String(rawText || "")
    .replace(/[✓✅⚠️🛡🌐↗🔍💬📋🔊▶🔇]/gu, " ")
    .replace(/[\u{1F300}-\u{1FAFF}]/gu, " ")
    .replace(/[`*_#]/g, " ")
    .replace(/^\s*[-•]\s+/gm, "")
    .replace(/\n{2,}/g, ". \n")
    .replace(/\r?\n/g, ". ")
    .replace(/https?:\/\/[^\s]+/gi, (u) => {
      try {
        const host = new URL(u).hostname.replace(/^www\./, "");
        return `web link to ${host}`;
      } catch {
        return "web link";
      }
    })
    .replace(/upi:\/\/[^\s]+/gi, "U-P-I payment link")
    .replace(/₹\s?([\d,]+(?:\.\d+)?)/g, "$1 rupees")
    .replace(/\b(?:Rs\.?|INR)\s*([\d,]+(?:\.\d+)?)/gi, "$1 rupees")
    .replace(/\b(\d{2,3})\/(\d{2,3})\b/g, "$1 over $2")
    .replace(/\s*[—–]\s*/g, ", ")
    .replace(/:\s+/g, ", ")
    .replace(/\(([^)]+)\)/g, ", $1, ")
    .replace(/\s*→\s*/g, " to ")
    .replace(/\s*•\s*/g, ". ")
    .replace(/\s*\|\s*/g, ". ")
    .replace(/\*401\*/g, "star 4 0 1 star")
    .replace(/\*\*21\*/g, "star star 2 1 star")
    .replace(/##002#/g, "hash hash 0 0 2 hash");

  if (!lang.toLowerCase().startsWith("hi")) {
    const replacements = [
      [/\bSpO2\b/gi, "oxygen level S-P-O-2"],
      [/\bBP\b/g, "blood pressure"],
      [/\bmmHg\b/gi, "millimeters of mercury"],
      [/\bmg\/dL\b/gi, "milligrams per deciliter"],
      [/\bMEWS\b/g, "early warning score"],
      [/\bSBAR\b/g, "S-B-A-R handoff"],
      [/\bABHA\b/g, "Aabha health ID"],
      [/\bPM-?JAY\b/gi, "P-M Jay"],
      [/\bFHIR\b/gi, "Fire medical standard"],
      [/\bWAF\b/g, "web firewall"],
      [/\bCSRF\b/g, "cross-site request protection"],
      [/\bIDOR\b/g, "cross-profile access protection"],
      [/\bPHC\b/g, "primary health center"],
      [/\bER\b/g, "emergency room"],
      [/\bICU\b/g, "I-C-U"],
      [/\bOTP\b/gi, "O-T-P"],
      [/\bUPI\b/gi, "U-P-I"],
      [/\bUTR\b/gi, "U-T-R reference"],
      [/\bRKS-/g, "case R-K-S "],
      [/\bRCL-/g, "referral R-C-L "],
      [/\bTRAI\b/g, "T-R-A-I"],
      [/\bKYC\b/g, "K-Y-C"],
      [/\bSMS\b/g, "S-M-S"],
      [/\bQR\b/g, "Q-R"],
      [/\bPIN\b/g, "pin"],
      [/\bURL\b/g, "web link"],
      [/\bACK\b/g, "acknowledgement"],
      [/\bNACK\b/g, "redirect notice"],
      [/\b1930\b/g, "19 30"],
      [/\b14567\b/g, "1 4 5 6 7"],
      [/\b1098\b/g, "10 98"],
      [/\b112\b/g, "1 1 2"],
      [/\b108\b/g, "1 0 8"],
      [/\b181\b/g, "1 8 1"],
      [/\.gov\.in\b/gi, " dot gov dot in"],
      [/\.apk\b/gi, " dot A-P-K file"],
    ];
    for (const [pat, rep] of replacements) {
      txt = txt.replace(pat, rep);
    }
  }

  return txt
    .replace(/\.\s*\./g, ".")
    .replace(/,\s*,/g, ",")
    .replace(/\s+/g, " ")
    .trim();
}

function splitHumanSpeechSegments(text, maxLen = 135) {
  const sentences = text
    .split(/(?<=[.!?।])\s+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const segments = [];

  for (const sentence of sentences) {
    if (sentence.length <= maxLen) {
      segments.push({ text: sentence, boundaryPause: 250 });
      continue;
    }
    const parts = sentence.split(/(?<=[,;:])\s+/).filter(Boolean);
    let buf = "";
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      if ((buf + " " + part).trim().length <= maxLen) {
        buf = (buf + " " + part).trim();
      } else {
        if (buf) segments.push({ text: buf, boundaryPause: 120 });
        buf = part.length <= maxLen ? part : part.slice(0, maxLen);
      }
    }
    if (buf) segments.push({ text: buf, boundaryPause: 250 });
  }
  return segments;
}

function analyzeClauseVocalics(clauseText, baseRate, basePitch, vocalTone, idx, total) {
  const low = clauseText.toLowerCase();
  let toneRate = baseRate;
  let tonePitch = basePitch;

  if (vocalTone === "gentle") {
    toneRate *= 0.94;
    tonePitch = Math.max(0.96, basePitch - 0.03);
  } else if (vocalTone === "crisp") {
    toneRate *= 1.03;
    tonePitch = Math.min(1.12, basePitch + 0.02);
  }

  const isQuestion = clauseText.endsWith("?") || /^(?:could you|would you|did you|are you|please share|please paste|which|what|क्या|कृपया)/i.test(low);
  const isGreeting = /^(?:hello|hi\b|welcome|i'm raksha mitra|namaste|नमस्ते)/i.test(low);
  const isWarning = /\b(scam|fraud|danger|do not|never|block immediately|critical|hijack|extortion|सावधान|धोखाधड़ी|खतरनाक)\b/i.test(low);
  const isReassuring = /\b(relief|safe|don't worry|i'm right here|here to help|completed|चिंता न करें|सुरक्षित)\b/i.test(low);

  let rate = toneRate;
  let pitch = tonePitch;

  if (isQuestion) {
    pitch += 0.045;
    rate *= 0.99;
  } else if (isWarning) {
    pitch -= 0.04;
    rate *= 0.93;
  } else if (isGreeting) {
    pitch += 0.03;
    rate *= 0.96;
  } else if (isReassuring) {
    pitch += 0.015;
    rate *= 0.95;
  }

  if (total > 2 && idx === total - 1 && !isQuestion) {
    pitch -= 0.025;
  }

  return {
    rate: Math.max(0.75, Math.min(1.32, rate)),
    pitch: Math.max(0.88, Math.min(1.18, pitch)),
  };
}

export function stopSpeaking() {
  activeQueue = [];
  currentUtterance = null;
  activeSpeaking = false;
  if (activeAudioEl) {
    try {
      activeAudioEl.pause();
      activeAudioEl.src = "";
    } catch {
      // Ignore audio cleanup error
    }
    activeAudioEl = null;
  }
  if (typeof window !== "undefined" && "speechSynthesis" in window) {
    try {
      window.speechSynthesis.cancel();
    } catch {
      // Ignore cancel error
    }
  }
  notifyState();
}

async function tryCloudNeuralSpeak(cleanText, speed) {
  if (!cloudTtsSupported || typeof fetch !== "function" || typeof Audio === "undefined") return false;
  try {
    const csrfResp = await fetch("/api/security/csrf", { credentials: "same-origin" });
    if (!csrfResp.ok) return false;
    const { csrf_token } = await csrfResp.json();
    const resp = await fetch("/api/assistant/tts", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf_token || "" },
      body: JSON.stringify({ text: cleanText, speed }),
    });
    if (!resp.ok) return false;
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const audio = new Audio(url);
    activeAudioEl = audio;
    activeSpeaking = true;
    notifyState();
    audio.onended = () => {
      URL.revokeObjectURL(url);
      if (activeAudioEl === audio) activeAudioEl = null;
      activeSpeaking = false;
      notifyState();
    };
    audio.onerror = () => {
      URL.revokeObjectURL(url);
      if (activeAudioEl === audio) activeAudioEl = null;
      activeSpeaking = false;
      notifyState();
    };
    await audio.play();
    return true;
  } catch {
    return false;
  }
}

export function speakText(text, lang = "en-IN", options = {}) {
  if (typeof window === "undefined" || !text) return false;
  const clean = humanizeSpeechText(text, lang);
  if (!clean) return false;

  const prefs = getVoicePrefs();
  const rate = Number(options.rate || prefs.rate || 0.97);
  const pitch = Number(options.pitch || prefs.pitch || 1.05);
  const vocalTone = options.vocalTone || prefs.vocalTone || "warm";

  if (cloudTtsSupported && !prefs.voiceName && navigator.onLine) {
    stopSpeaking();
    tryCloudNeuralSpeak(clean, rate).then((played) => {
      if (!played) speakViaWebSpeech(clean, lang, rate, pitch, vocalTone);
    });
    return true;
  }
  return speakViaWebSpeech(clean, lang, rate, pitch, vocalTone);
}

function speakViaWebSpeech(clean, lang, rate, pitch, vocalTone = "warm") {
  if (!("speechSynthesis" in window)) return false;
  try {
    stopSpeaking();
    const segments = splitHumanSpeechSegments(clean);
    if (!segments.length) return false;
    activeQueue = segments;
    const totalCount = segments.length;
    let spokenIdx = 0;
    activeSpeaking = true;
    notifyState();

    const speakNext = () => {
      if (!activeSpeaking || !activeQueue.length) {
        activeSpeaking = false;
        currentUtterance = null;
        notifyState();
        return;
      }
      const seg = activeQueue.shift();
      const prosody = analyzeClauseVocalics(seg.text, rate, pitch, vocalTone, spokenIdx, totalCount);
      spokenIdx += 1;

      const u = new SpeechSynthesisUtterance(seg.text);
      const voice = pickBestVoice(lang);
      if (voice) {
        u.voice = voice;
        u.lang = voice.lang || lang;
      } else {
        u.lang = lang;
      }
      u.rate = prosody.rate;
      u.pitch = prosody.pitch;
      u.volume = 1.0;

      u.onend = () => {
        if (activeSpeaking) {
          setTimeout(speakNext, seg.boundaryPause || 220);
        }
      };
      u.onerror = () => {
        activeSpeaking = false;
        currentUtterance = null;
        notifyState();
      };
      currentUtterance = u;
      window.speechSynthesis.speak(u);
    };

    // Wait briefly if voices haven't populated yet on first page paint
    if (!getLoadedVoices().length && "onvoiceschanged" in window.speechSynthesis) {
      let started = false;
      const startOnce = () => {
        if (started) return;
        started = true;
        speakNext();
      };
      window.speechSynthesis.addEventListener("voiceschanged", startOnce, { once: true });
      setTimeout(startOnce, 180);
    } else {
      speakNext();
    }
    return true;
  } catch {
    activeSpeaking = false;
    notifyState();
    return false;
  }
}

export function buildWorkspaceSpeechBrief(bundle, mode, lang = "en-IN") {
  const p = bundle?.profile || {};
  const isHi = lang === "hi";
  const activeSos = (bundle?.sos_events || []).filter((s) => s.active);
  const scams = (bundle?.scam_scans || []).filter((s) => s.verdict === "Scam");
  const refs = bundle?.referrals || [];
  const latestVital = (bundle?.recovery_vitals || []).slice(-1)[0];
  const adh = bundle?.adherence || {};

  if (isHi) {
    if (mode === "raksha") {
      const latest = bundle?.scam_scans?.[0];
      return `${p.full_name || "नागरिक"} के लिए रक्षा सुरक्षा केंद्र। ${activeSos.length ? `अभी ${activeSos.length} सक्रिय एसओएस अलर्ट है।` : "कोई सक्रिय एसओएस अलर्ट नहीं है।"} ${latest ? `ताज़ा स्कैन परिणाम ${latest.verdict} है, जोखिम स्कोर ${latest.risk_score} प्रति सौ।` : ""} आपातकाल में 112 या साइबर धोखाधड़ी के लिए 1930 पर कॉल करें।`;
    }
    if (mode === "referral") {
      const top = refs[0];
      return top
        ? `रेफरल डेस्क। ताज़ा मरीज़ ${top.patient_name}, कोड ${top.referral_code}, स्थिति ${top.status}, गंभीरता स्कोर ${top.mews_score}। अस्पताल ${top.to_hospital}।`
        : "रेफरल डेस्क तैयार है।";
    }
    if (mode === "recovery") {
      return `होम रिकवरी। दवा अनुपालन ${adh.adherence_pct || 100} प्रतिशत, ज़ोन ${adh.zone || "GREEN"}। ${latestVital ? `ताज़ा ब्लड प्रेशर ${latestVital.systolic} बटा ${latestVital.diastolic}, ऑक्सीजन ${latestVital.spo2} प्रतिशत।` : ""}`;
    }
    return `${p.full_name || "नागरिक"} का रक्षा केयरलिंक डैशबोर्ड। रक्त समूह ${p.blood_group || "ज्ञात नहीं"}। ${activeSos.length} सक्रिय एसओएस और ${scams.length} पकड़े गए स्कैम अलर्ट। सहायता के लिए नीचे दाईं ओर रक्षा मित्र सहायक खोलें।`;
  }

  if (mode === "raksha") {
    const latest = bundle?.scam_scans?.[0];
    return `Raksha Scam and SOS Shield for ${p.full_name || "patient"}. ${
      activeSos.length ? `Attention: ${activeSos.length} emergency SOS alert is currently active.` : "No emergency SOS is active right now."
    } ${
      bundle?.sos_security?.pin_lock_enabled ? "Family Safe-PIN lock is armed." : "Safe-PIN lock is currently off."
    } ${
      latest ? `Latest scam scan is ${latest.verdict} with risk score ${latest.risk_score} out of 100.` : ""
    } You can paste any suspicious message, UPI QR link, or phone number, or ask Raksha Mitra assistant for help.`;
  }
  if (mode === "monitor") {
    const ping = bundle?.telemetry_pings?.[0];
    return `Live Multi-Phone Monitor for workspace ${bundle?.workspace_id || "DEMO-INDIA"}. ${
      activeSos.length ? `Warning: ${activeSos.length} active SOS beacon detected.` : "All SOS beacons clear."
    } ${ping ? `Latest heartbeat from ${ping.device_role}: battery ${ping.battery_pct} percent, status ${ping.awake_status}.` : ""}`;
  }
  if (mode === "referral") {
    const top = refs[0];
    return top
      ? `Clinic to Hospital Referral Desk. Active referral ${top.referral_code} for ${top.patient_name}, urgency ${top.urgency}, MEWS ${top.mews_score}, routing from ${top.from_clinic} to ${top.to_hospital}. Current status is ${top.status}.`
      : "Clinic to Hospital Referral Desk is open and ready to create an SBAR handoff.";
  }
  if (mode === "recovery") {
    return `Home Recovery and Caregiver Tiers. Medication adherence is ${adh.adherence_pct ?? 100} percent in the ${adh.zone || "GREEN"} zone. ${
      latestVital ? `Latest vitals show BP ${latestVital.systolic}/${latestVital.diastolic}, SpO2 ${latestVital.spo2} percent, blood sugar ${latestVital.sugar}.` : ""
    }`;
  }
  if (mode === "emergency") {
    return `Offline Emergency Medical ID for ${p.full_name || "patient"}, age ${p.age || ""}, blood group ${p.blood_group || "unknown"}. Critical allergies: ${(p.allergies || []).join(", ") || "none"}. ABHA ID is ${p.abha_id || "not set"}.`;
  }
  if (mode === "security") {
    return `Application Security and Audit Center. Web Application Firewall, CSRF protection, and rate limiting are active. Audit chain verification is ${bundle?.audit_chain?.valid ? "verified tamper-free" : "requiring attention"}.`;
  }
  return `Welcome to RakshaCareLink for ${p.full_name || "patient"}, blood group ${p.blood_group || "unknown"}. ${
    activeSos.length ? `${activeSos.length} active SOS alert.` : "All emergency beacons clear."
  } ${scams.length} scam threat caught. Closed-loop referral completion is ${bundle?.referral_metrics?.closed_loop_pct ?? 100} percent. Tap Read Aloud anytime or ask Raksha Mitra assistant to perform any task.`;
}

export function startVoiceInput(onResult, onError, lang = "en-IN") {
  const SR = typeof window !== "undefined" ? (window.SpeechRecognition || window.webkitSpeechRecognition) : null;
  if (!SR) {
    if (onError) onError("Voice dictation unavailable in this browser; please type or paste text.");
    return null;
  }
  const rec = new SR();
  rec.lang = lang === "hi" ? "hi-IN" : lang;
  rec.interimResults = false;
  rec.maxAlternatives = 1;
  rec.onresult = (e) => onResult(e.results?.[0]?.[0]?.transcript || "");
  rec.onerror = (e) => onError && onError(`Voice error: ${e.error}`);
  rec.start();
  return rec;
}
