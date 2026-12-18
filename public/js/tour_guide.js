import { esc } from "./api.js";
import { speakText, stopSpeaking } from "./voice.js";

export const TOUR_STEPS = [
  {
    id: "accessibility",
    mode: "home",
    selector: ".header-actions",
    fallbackSelector: ".site-header",
    badge: "STEP 1 • COMFORT & VOICE",
    badge_hi: "चरण 1 • भाषा और आवाज़",
    title: "Comfortable Text, Language & Read Aloud",
    title_hi: "बड़े अक्षर, भाषा और बोलकर सुनें",
    body: "Use EN / हिन्दी to switch languages anytime. Tap A+ for bigger easy-to-read letters, Contrast for bright dark-mode visibility, or Read Aloud so I can read any page for you.",
    body_hi: "ऊपर दिए गए EN / हिन्दी बटन से भाषा बदलें। बड़े अक्षरों के लिए A+, साफ दिखने के लिए Contrast, और पूरा पेज सुनने के लिए Read Aloud दबाएँ।",
    tip: "Senior Tip: Tap Guide Me in the top bar whenever you want this tour again.",
    tip_hi: "सुझाव: आप ऊपर 'Guide Me' दबाकर यह टूर कभी भी दोबारा देख सकते हैं।",
  },
  {
    id: "helplines",
    mode: "home",
    selector: ".helpline-grid",
    fallbackSelector: "#app-root",
    badge: "STEP 2 • 1-TAP EMERGENCY CALLS",
    badge_hi: "चरण 2 • एक-टैप हेल्पलाइन",
    title: "Official 1-Tap National Helplines",
    title_hi: "आपातकालीन नंबरों पर सीधा कॉल",
    body: "Tap any tile here to dial India's official help numbers directly: 112 for Police Emergency, 108 for Ambulance, 1930 for Cyber Scam Freeze, and 14567 for the Senior Citizen Elder Line.",
    body_hi: "यहाँ किसी भी कार्ड को दबाकर तुरंत कॉल करें: 112 पुलिस आपातकाल, 108 एम्बुलेंस, 1930 साइबर धोखाधड़ी, और 14567 वरिष्ठ नागरिक सहायता के लिए।",
    tip: "Works offline too — save these tiles on your phone home screen for instant calling.",
    tip_hi: "यह बिना इंटरनेट के भी काम करता है।",
  },
  {
    id: "privacy",
    mode: "home",
    selector: "#btn-auth",
    fallbackSelector: "#btn-space",
    badge: "STEP 3 • PRIVATE LOCKED PROFILES",
    badge_hi: "चरण 3 • निजी सुरक्षित प्रोफ़ाइल",
    title: "Your Private Account, 2FA & Confidential Docs",
    title_hi: "निजी प्रोफ़ाइल, 2FA सुरक्षा और गोपनीय दस्तावेज़",
    body: "Tap Private Profiles to create a password-protected account and link Microsoft Authenticator 2FA. Your medical reports, discharge papers, prescriptions, and receipts stay locked inside Confidential Docs so nobody else — not even the AI assistant — can read them without both your password and 2FA code.",
    body_hi: "Private Profiles से पासवर्ड व Microsoft Authenticator 2FA सुरक्षित खाता बनाएँ। आपकी मेडिकल रिपोर्ट, डिस्चार्ज पेपर, रसीदें और पर्चे Confidential Docs में पूरी तरह लॉक रहते हैं।",
    tip: "Keep your one-time Recovery Code written in your diary in case you forget your password.",
    tip_hi: "अपना पासवर्ड रिकवरी कोड हमेशा सुरक्षित डायरी में लिखकर रखें।",
  },
  {
    id: "sos",
    mode: "raksha",
    selector: ".sos-banner",
    fallbackSelector: "#app-root",
    badge: "STEP 4 • EMERGENCY SOS SHIELD",
    badge_hi: "चरण 4 • आपातकालीन SOS सुरक्षा",
    title: "5-Second SOS, Silent Alert & Cover Screen",
    title_hi: "5-सेकंड SOS, साइलेंट अलर्ट और कवर स्क्रीन",
    body: "Press TRIGGER 5s SOS in an emergency — you have 5 seconds to cancel if tapped by mistake. If someone is pressuring you on a video call, tap Silent SOS or Cover Screen to alert family quietly.",
    body_hi: "संकट में TRIGGER 5s SOS दबाएँ (गलती से दबने पर 5 सेकंड में रद्द कर सकते हैं)। यदि कोई वीडियो कॉल पर डराए, तो चुपचाप Silent SOS या Cover Screen दबाएँ।",
    tip: "Never stay on a frightening 'Digital Arrest' video call — hang up and tap Silent SOS or call 1930.",
    tip_hi: "नकली पुलिस वीडियो कॉल से डरें नहीं — तुरंत कॉल काटें और 1930 पर संपर्क करें।",
  },
  {
    id: "scam_shield",
    mode: "raksha",
    selector: "#rc-url-input",
    fallbackSelector: ".grid-2 .card",
    badge: "STEP 5 • SCAM, LINK & UPI CHECKER",
    badge_hi: "चरण 5 • स्कैम, लिंक व UPI जांच",
    title: "Check Any Suspicious Message, Link or Call",
    title_hi: "संदिग्ध मैसेज, लिंक या कॉल जांचें",
    body: "Never click a doubtful WhatsApp link or install an .apk file. Copy and paste the message, link, UPI QR, or caller number here to get a clear Scam or Safe result plus a 1930 evidence report.",
    body_hi: "किसी अनजान लिंक पर क्लिक न करें और .apk फाइल इंस्टॉल न करें। संदिग्ध संदेश, लिंक या नंबर यहाँ पेस्ट करें और तुरंत जानें कि वह सुरक्षित है या धोखाधड़ी।",
    tip: "Remember: You NEVER enter your UPI PIN or dial *401* to receive money.",
    tip_hi: "याद रखें: पैसे प्राप्त करने के लिए कभी भी UPI PIN या *401* नहीं डालना होता।",
  },
  {
    id: "monitor",
    mode: "monitor",
    selector: "#app-root section",
    fallbackSelector: "#app-root",
    badge: "STEP 6 • FAMILY LIVE MONITOR",
    badge_hi: "चरण 6 • परिवार लाइव मॉनिटर",
    title: "Live Phone Safety Heartbeat & Check-In",
    title_hi: "लाइव फ़ोन लोकेशन और सुरक्षा निगरानी",
    body: "Your trusted family caregiver sees your phone battery level, city/GPS heartbeat, active safety check-in timer, and any silent alerts here in real time every 5 seconds.",
    body_hi: "यहाँ आपके परिवार के विश्वसनीय सदस्य आपकी फ़ोन बैटरी, लोकेशन पिंग और सुरक्षा टाइमर की स्थिति हर 5 सेकंड में लाइव देख सकते हैं।",
    tip: "Going out alone? Ask Raksha Mitra to arm a 15-minute Safety Check-In Timer.",
    tip_hi: "अकेले बाहर जाते समय रक्षा मित्र से 15 मिनट का सेफ्टी चेक-इन टाइमर लगाने को कहें।",
  },
  {
    id: "referral",
    mode: "referral",
    selector: "#app-root section",
    fallbackSelector: "#app-root",
    badge: "STEP 7 • HOSPITAL & 108 BEDS",
    badge_hi: "चरण 7 • अस्पताल और 108 बेड",
    title: "Find Right Hospitals & Lock 108 Beds",
    title_hi: "सही अस्पताल चुनें और बेड सुरक्षित करें",
    body: "When a local clinic sends a patient onward, this desk recommends the nearest hospital with matching blood group stock and available ICU or oxygen beds, and reserves a 30-minute bed hold with 108 ambulance dispatch.",
    body_hi: "गाँव या क्लिनिक से बड़े अस्पताल भेजते समय यह पेज सही ब्लड ग्रुप, ICU बेड और 108 एम्बुलेंस की तुरंत बुकिंग दिखाता है।",
    tip: "No patient is lost between clinics — every referral has a tracking code and 2G SMS handoff.",
    tip_hi: "हर रेफरल के लिए एक ट्रैकिंग कोड और ऑफ़लाइन SMS टोकन बनता है।",
  },
  {
    id: "recovery",
    mode: "recovery",
    selector: "#app-root section",
    fallbackSelector: "#app-root",
    badge: "STEP 8 • HOME RECOVERY & MEDICINES",
    badge_hi: "चरण 8 • घर पर देखभाल और दवाइयाँ",
    title: "Discharge Medicines, Vitals & Caregiver Tiers",
    title_hi: "दवाइयों की सूची और स्वास्थ्य जांच",
    body: "Track which hospital medicines are newly added, changed, or stopped so there is zero confusion after coming home. Log BP, oxygen (SpO2), and blood sugar to see Green, Yellow, or Red safety zones.",
    body_hi: "अस्पताल से छुट्टी के बाद कौन सी दवा नई जुड़ी, बदली या बंद हुई है — यहाँ साफ दिखता है। आप BP, शुगर और ऑक्सीजन भी दर्ज कर सकते हैं।",
    tip: "You control whether relatives have View-Only access or can help log your doses.",
    tip_hi: "आप तय करते हैं कि कौन केवल देख सकता है और कौन दवाइयाँ दर्ज कर सकता है।",
  },
  {
    id: "emergency",
    mode: "emergency",
    selector: "#app-root section",
    fallbackSelector: "#app-root",
    badge: "STEP 9 • OFFLINE MEDICAL ID CARD",
    badge_hi: "चरण 9 • ऑफ़लाइन मेडिकल ID कार्ड",
    title: "Printable Offline ICE Medical ID & QR",
    title_hi: "ऑफ़लाइन मेडिकल कार्ड और QR कोड",
    body: "This screen holds your Blood Group, Critical Allergies, Chronic Conditions, ABHA ID, and Trusted Family Contact Phone along with an Offline QR code that doctors can scan even without internet.",
    body_hi: "इस कार्ड में आपका ब्लड ग्रुप, गंभीर एलर्जी, बीमारियाँ, ABHA ID और परिवार का नंबर ऑफ़लाइन QR कोड के साथ हमेशा उपलब्ध रहता है।",
    tip: "Tap Print / Save PDF on this tab to keep a paper copy inside your wallet.",
    tip_hi: "प्रिंट या PDF सेव करके एक कॉपी अपने पर्स में जरूर रखें।",
  },
  {
    id: "assistant",
    mode: "security",
    selector: "#btn-assistant-fab",
    fallbackSelector: "#app-root section",
    badge: "STEP 10 • SECURITY & RAKSHA MITRA AI",
    badge_hi: "चरण 10 • सुरक्षा और रक्षा मित्र AI",
    title: "Security Firewall & Your 24x7 Raksha Mitra AI",
    title_hi: "साइबर सुरक्षा और आपकी रक्षा मित्र AI सहायक",
    body: "Behind the scenes, an OWASP Firewall guards against hackers and fake uploads. And whenever you feel unsure, simply tap Ask Raksha Mitra at the bottom right — talk or type naturally, and I will check scams, call for help, or guide you step by step.",
    body_hi: "हमारा मजबूत सुरक्षा फ़ायरवॉल आपको हैकर्स और वायरस से बचाता है। जब भी कोई मदद चाहिए, नीचे 'Ask Raksha Mitra' दबाएँ — बोलकर या लिखकर पूछें, मैं हर काम में आपकी मदद करूँगी।",
    tip: "You completed the full tour! Try tapping Ask Raksha Mitra and saying: 'I got a suspicious message'.",
    tip_hi: "पूरा गाइड टूर पूरा हुआ! अब नीचे 'Ask Raksha Mitra' दबाकर कोई भी सवाल पूछें।",
  },
];

let activeTourState = null;

function createTourDom() {
  let root = document.getElementById("tour-overlay-root");
  if (root) return root;
  root = document.createElement("div");
  root.id = "tour-overlay-root";
  root.className = "tour-overlay hidden no-print";
  root.setAttribute("role", "dialog");
  root.setAttribute("aria-modal", "true");
  root.setAttribute("aria-labelledby", "tour-step-title");
  root.innerHTML = `
    <div id="tour-backdrop-dim" class="tour-backdrop-dim"></div>
    <div id="tour-spotlight" class="tour-spotlight hidden" aria-hidden="true"></div>
    <div id="tour-card" class="tour-card">
      <div class="tour-card-top">
        <span id="tour-badge" class="tour-badge">STEP 1 OF 10</span>
        <div class="tour-top-btns">
          <button id="tour-voice-toggle" class="tour-mini-btn active" type="button" title="Toggle Spoken Step Guidance">🔊 Voice On</button>
          <button id="tour-close-btn" class="tour-close-x" type="button" aria-label="Close Guided Tour">✕</button>
        </div>
      </div>
      <div id="tour-dots" class="tour-dots" aria-label="Tour Step Progress"></div>
      <h2 id="tour-step-title" class="tour-step-title"></h2>
      <p id="tour-step-body" class="tour-step-body"></p>
      <div id="tour-step-tip" class="tour-step-tip"></div>
      <div class="tour-actions">
        <button id="tour-prev-btn" class="btn btn-outline" type="button">← Back</button>
        <button id="tour-replay-btn" class="btn btn-outline" type="button">🔊 Listen</button>
        <button id="tour-next-btn" class="btn btn-primary btn-lg" type="button">Next →</button>
      </div>
    </div>
  `;
  document.body.appendChild(root);
  return root;
}

function positionSpotlightAndCard(selector, fallbackSelector) {
  const spotlight = document.getElementById("tour-spotlight");
  const backdropDim = document.getElementById("tour-backdrop-dim");
  const card = document.getElementById("tour-card");
  if (!spotlight || !card || !backdropDim) return;

  let target = selector ? document.querySelector(selector) : null;
  if (!target && fallbackSelector) {
    target = document.querySelector(fallbackSelector);
  }

  if (!target) {
    spotlight.classList.add("hidden");
    backdropDim.classList.remove("hidden");
    card.style.top = "";
    card.style.bottom = "";
    return;
  }

  const rect = target.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) {
    spotlight.classList.add("hidden");
    backdropDim.classList.remove("hidden");
    return;
  }

  const pad = 8;
  const top = Math.max(6, rect.top - pad);
  const left = Math.max(6, rect.left - pad);
  const right = Math.min(window.innerWidth - 6, rect.right + pad);
  const bottom = Math.min(window.innerHeight - 6, rect.bottom + pad);
  const w = Math.max(36, right - left);
  const h = Math.max(36, bottom - top);

  backdropDim.classList.add("hidden");
  spotlight.classList.remove("hidden");
  spotlight.style.top = `${top}px`;
  spotlight.style.left = `${left}px`;
  spotlight.style.width = `${w}px`;
  spotlight.style.height = `${h}px`;

  // Place card opposite to the spotlight vertically so the highlighted feature stays readable
  const vh = window.innerHeight;
  const targetMidY = top + h / 2;
  if (vh > 520) {
    if (targetMidY > vh * 0.55) {
      card.style.top = "16px";
      card.style.bottom = "auto";
    } else {
      card.style.top = "auto";
      card.style.bottom = "18px";
    }
  } else {
    card.style.top = "auto";
    card.style.bottom = "12px";
  }
}

function resolveStartIndex(topic) {
  const low = String(topic || "").toLowerCase();
  if (!low) return 0;
  if (/(scam|upi|link|message|caller|apk)/.test(low)) return 4;
  if (/(sos|silent|cover|emergency call)/.test(low)) return 3;
  if (/(monitor|heartbeat|battery|gps)/.test(low)) return 5;
  if (/(hospital|referral|bed|108|ambulance)/.test(low)) return 6;
  if (/(recovery|medicine|med|vital|tier)/.test(low)) return 7;
  if (/(ice|medical id|fhir|abha|qr)/.test(low)) return 8;
  if (/(privacy|profile|private|space|pair)/.test(low)) return 2;
  if (/(helpline|112|1930|14567)/.test(low)) return 1;
  if (/(security|waf|firewall|assistant|mitra)/.test(low)) return 9;
  return 0;
}

export function stopGuidedTour() {
  stopSpeaking();
  const root = document.getElementById("tour-overlay-root");
  if (root) root.classList.add("hidden");
  if (activeTourState?.cleanup) {
    activeTourState.cleanup();
  }
  activeTourState = null;
}

export async function startGuidedTour({ getCtx, startStep = 0, topic = "" } = {}) {
  if (!getCtx) return;
  const overlay = createTourDom();
  if (activeTourState?.cleanup) activeTourState.cleanup();

  // Close assistant drawer if open so the senior sees the app screens underneath clearly
  const asstDrawer = document.getElementById("assistant-drawer");
  if (asstDrawer && !asstDrawer.classList.contains("hidden")) {
    asstDrawer.classList.add("hidden");
  }

  let index = topic ? resolveStartIndex(topic) : Math.max(0, Math.min(TOUR_STEPS.length - 1, Number(startStep) || 0));
  let voiceEnabled = true;

  const badgeEl = document.getElementById("tour-badge");
  const titleEl = document.getElementById("tour-step-title");
  const bodyEl = document.getElementById("tour-step-body");
  const tipEl = document.getElementById("tour-step-tip");
  const dotsEl = document.getElementById("tour-dots");
  const prevBtn = document.getElementById("tour-prev-btn");
  const nextBtn = document.getElementById("tour-next-btn");
  const replayBtn = document.getElementById("tour-replay-btn");
  const voiceToggleBtn = document.getElementById("tour-voice-toggle");
  const closeBtn = document.getElementById("tour-close-btn");

  const speakStep = () => {
    const step = TOUR_STEPS[index];
    const ctx = getCtx();
    const isHi = ctx.lang === "hi";
    const text = isHi
      ? `${step.title_hi}. ${step.body_hi} ${step.tip_hi}`
      : `${step.title}. ${step.body} ${step.tip}`;
    speakText(text, isHi ? "hi-IN" : "en-IN");
  };

  const renderStep = async () => {
    const step = TOUR_STEPS[index];
    const ctx = getCtx();
    const isHi = ctx.lang === "hi";

    if (ctx.mode !== step.mode && ctx.setMode) {
      await ctx.setMode(step.mode);
    }

    // Give async views up to ~220ms to mount their sections before targeting
    let attempts = 0;
    while (attempts < 8 && !document.querySelector(step.selector)) {
      await new Promise((r) => setTimeout(r, 35));
      attempts += 1;
    }

    const target = document.querySelector(step.selector) || document.querySelector(step.fallbackSelector);
    if (target) {
      try {
        target.scrollIntoView({ behavior: "smooth", block: "center" });
      } catch {
        // Ignore smooth scroll edge cases
      }
    }

    badgeEl.textContent = isHi
      ? `${step.badge_hi} (${index + 1}/${TOUR_STEPS.length})`
      : `${step.badge} (${index + 1}/${TOUR_STEPS.length})`;
    titleEl.textContent = isHi ? step.title_hi : step.title;
    bodyEl.textContent = isHi ? step.body_hi : step.body;
    tipEl.textContent = isHi ? step.tip_hi : step.tip;

    dotsEl.innerHTML = TOUR_STEPS.map(
      (s, i) =>
        `<button class="tour-dot ${i === index ? "active" : i < index ? "done" : ""}" data-tour-jump="${i}" type="button" aria-label="Go to step ${i + 1}: ${esc(isHi ? s.title_hi : s.title)}">${i + 1}</button>`
    ).join("");
    dotsEl.querySelectorAll("[data-tour-jump]").forEach((btn) => {
      btn.addEventListener("click", () => {
        index = Number(btn.getAttribute("data-tour-jump")) || 0;
        renderStep();
      });
    });

    prevBtn.disabled = index === 0;
    prevBtn.textContent = isHi ? "← पिछला" : "← Back";
    replayBtn.textContent = isHi ? "🔊 फिर सुनें" : "🔊 Listen";
    nextBtn.textContent =
      index === TOUR_STEPS.length - 1
        ? isHi
          ? "✓ टूर पूरा करें"
          : "✓ Finish Tour"
        : isHi
        ? "अगला चरण →"
        : "Next Step →";
    voiceToggleBtn.textContent = voiceEnabled
      ? isHi
        ? "🔊 आवाज़ चालू"
        : "🔊 Voice On"
      : isHi
      ? "🔇 आवाज़ बंद"
      : "🔇 Voice Off";
    voiceToggleBtn.classList.toggle("active", voiceEnabled);

    overlay.classList.remove("hidden");
    requestAnimationFrame(() => positionSpotlightAndCard(step.selector, step.fallbackSelector));
    setTimeout(() => positionSpotlightAndCard(step.selector, step.fallbackSelector), 260);

    if (voiceEnabled) {
      speakStep();
    } else {
      stopSpeaking();
    }
  };

  const onReposition = () => {
    const step = TOUR_STEPS[index];
    if (step) positionSpotlightAndCard(step.selector, step.fallbackSelector);
  };

  const onKeyDown = (e) => {
    if (overlay.classList.contains("hidden")) return;
    if (e.key === "Escape") {
      e.preventDefault();
      stopGuidedTour();
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      if (index < TOUR_STEPS.length - 1) {
        index += 1;
        renderStep();
      } else {
        stopGuidedTour();
      }
    } else if (e.key === "ArrowLeft" && index > 0) {
      e.preventDefault();
      index -= 1;
      renderStep();
    }
  };

  prevBtn.onclick = () => {
    if (index > 0) {
      index -= 1;
      renderStep();
    }
  };
  nextBtn.onclick = () => {
    if (index < TOUR_STEPS.length - 1) {
      index += 1;
      renderStep();
    } else {
      stopGuidedTour();
      const ctx = getCtx();
      if (ctx?.toast) {
        ctx.toast(ctx.lang === "hi" ? "गाइड टूर पूरा हुआ! आप किसी भी समय Ask Raksha Mitra से मदद ले सकते हैं।" : "Guided Tour complete! Ask Raksha Mitra anytime for help.");
      }
    }
  };
  replayBtn.onclick = () => speakStep();
  voiceToggleBtn.onclick = () => {
    voiceEnabled = !voiceEnabled;
    if (voiceEnabled) {
      speakStep();
    } else {
      stopSpeaking();
    }
    const ctx = getCtx();
    const isHi = ctx.lang === "hi";
    voiceToggleBtn.textContent = voiceEnabled
      ? isHi
        ? "🔊 आवाज़ चालू"
        : "🔊 Voice On"
      : isHi
      ? "🔇 आवाज़ बंद"
      : "🔇 Voice Off";
    voiceToggleBtn.classList.toggle("active", voiceEnabled);
  };
  closeBtn.onclick = () => stopGuidedTour();

  window.addEventListener("resize", onReposition);
  window.addEventListener("scroll", onReposition, { passive: true });
  document.addEventListener("keydown", onKeyDown);

  activeTourState = {
    cleanup: () => {
      window.removeEventListener("resize", onReposition);
      window.removeEventListener("scroll", onReposition);
      document.removeEventListener("keydown", onKeyDown);
    },
  };

  await renderStep();
}
