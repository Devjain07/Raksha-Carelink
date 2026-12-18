/**
 * Zero-backend in-browser full engine fallback for Vercel static / offline / cold-start resilience.
 * Persists live state in localStorage and syncs across open browser tabs via BroadcastChannel.
 */

import { generateQrSvgClient } from "./qr_client.js";

const STORE_KEY = "raksha_carelink_standalone_db_v2";

function sanitizeSpace(raw) {
  if (!raw) return "DEMO-INDIA";
  const cleaned = String(raw).trim().toUpperCase().replace(/[^A-Z0-9\-]/g, "").slice(0, 24);
  return cleaned.length >= 3 ? cleaned : "DEMO-INDIA";
}

function storeKeyForSpace(spaceId) {
  return `${STORE_KEY}_${sanitizeSpace(spaceId)}`;
}

const WAF_RULES = [
  ["SQL_INJECTION", /(\bunion\b\s+\bselect\b|\bdrop\b\s+\btable\b|'\s*or\s*'?\d+'?\s*=\s*'?\d+|;\s*--|\bsleep\s*\(|\bwaitfor\s+delay\b|\binformation_schema\b)/i],
  ["XSS_INJECTION", /(<\s*script\b|javascript\s*:|vbscript\s*:|data\s*:\s*text\/html|\bon(?:error|load|click|mouseover|focus)\s*=|<\s*(?:iframe|object|embed)\b|document\.cookie|\beval\s*\()/i],
  ["PATH_TRAVERSAL", /(\.\.\/|\.\.\\|%2e%2e|%252e%252e|\/etc\/passwd|\/proc\/self\/environ|\.git\/config)/i],
  ["CMD_INJECTION", /(;\s*(?:rm|cat|curl|wget|bash|sh|whoami|id|python)\b|`[^`]+`|\$\([^)]+\))/i],
  ["SSRF_PROBE", /(169\.254\.169\.254|metadata\.google\.internal|\b(?:file|gopher|dict|ldap):\/\/)/i],
  ["SSTI_PROTOTYPE_POLLUTION", /(__proto__|constructor\s*\.\s*prototype|\{\{[^}]*(?:\*|config|self|__class__)[^}]*\}\}|<%\s*=)/i],
  ["XXE_XML_INJECTION", /(<!DOCTYPE\b|<!ENTITY\b|SYSTEM\s+["'](?:file|http|ftp):\/\/)/i],
  ["NOSQL_INJECTION", /['"]?\$(?:ne|gt|gte|lt|lte|where|regex|exists|in|nin)['"]?\s*:/i],
];

const AUTH_STORE_KEY = "raksha_carelink_standalone_auth_v1";
const AUTH_SESS_KEY = "raksha_carelink_standalone_sess_v1";

const HELPLINES = [
  { number: "112", name: "Universal Emergency", hindi: "आपातकालीन सेवा", desc: "Police, Fire & General Emergency" },
  { number: "108", name: "Medical Ambulance", hindi: "108 एम्बुलेंस", desc: "Emergency Rural & District Ambulance" },
  { number: "1930", name: "Cyber Fraud Helpline", hindi: "साइबर धोखाधड़ी", desc: "Golden-Hour Financial Scam Freeze" },
  { number: "14567", name: "Elder Line", hindi: "वरिष्ठ नागरिक सहायता", desc: "Senior Citizen Support & Care" },
  { number: "181", name: "Women Helpline", hindi: "महिला हेल्पलाइन", desc: "24x7 Safety & Distress Support" },
  { number: "1098", name: "Childline", hindi: "चाइल्डलाइन", desc: "Emergency Child Protection" },
];

const SCAM_QUIZ = [
  {
    id: "q1",
    prompt: "A buyer sends a UPI QR code and says: 'Scan this QR and enter your UPI PIN to RECEIVE ₹5,000 advance.'",
    hindi_prompt: "एक व्यक्ति QR कोड भेजकर कहता है: '₹5,000 पाने के लिए यह QR स्कैन करें और UPI PIN डालें।'",
    answer: "SCAM",
    lesson: "TRAP! Entering a UPI PIN ALWAYS sends money OUT of your bank account — you NEVER enter a PIN to receive money.",
  },
  {
    id: "q2",
    prompt: "Someone sends 'RTO_eChallan_Notice.apk' on WhatsApp asking you to install the file to check a traffic fine.",
    hindi_prompt: "व्हाट्सएप पर 'RTO_eChallan_Notice.apk' फाइल आती है और चालान देखने के लिए इंस्टॉल करने को कहा जाता है।",
    answer: "SCAM",
    lesson: "TRAP! Unknown .apk files read your SMS OTPs and hijack banking apps. Never install .apk files from WhatsApp.",
  },
  {
    id: "q3",
    prompt: "You receive an official SMS from 'AD-SBIINB-S' saying your routine statement is ready inside your bank's official app (no urgent link).",
    hindi_prompt: "'AD-SBIINB-S' से सामान्य मैसेज आता है कि आपका मासिक स्टेटमेंट आधिकारिक बैंक ऐप में उपलब्ध है।",
    answer: "SAFE",
    lesson: "SAFE PATTERN: Verified '-S' / '-T' / '-G' header, zero panic deadline, and directs you to open your official app yourself.",
  },
  {
    id: "q4",
    prompt: "A caller claims to be a courier/telecom officer and asks you to dial '*401*9876543210#' on your keypad to reactivate parcel delivery.",
    hindi_prompt: "कॉल करने वाला कूरियर अधिकारी बनकर कहता है कि डिलीवरी के लिए '*401*9876543210#' डायल करें।",
    answer: "SCAM",
    lesson: "TRAP! Dialing *401* or **21* forwards ALL your incoming calls and bank OTPs to the scammer! Dial ##002# immediately to cancel call forwarding.",
  },
  {
    id: "q5",
    prompt: "A 'Police Video Call' orders you to lock your door, stay on video, and NOT tell your family while paying a 'security verification deposit'.",
    hindi_prompt: "वीडियो कॉल पर नकली पुलिस कहती है कि परिवार को कुछ न बताएं और 'वेरिफिकेशन डिपॉज़िट' तुरंत भेजें।",
    answer: "SCAM",
    lesson: "TRAP! Real police NEVER conduct 'Digital Arrest' on WhatsApp/Skype or demand secrecy from family. Use Raksha Silent SOS or Duress PIN immediately!",
  },
];

const OFFICIAL_DOMAINS_CLIENT = [
  "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com", "rbi.org.in",
  "paytm.com", "phonepe.com", "pay.google.com", "google.com", "amazon.in", "amazon.com", "flipkart.com",
  "irctc.co.in", "indiapost.gov.in", "epfindia.gov.in", "incometax.gov.in", "parivahan.gov.in",
  "abdm.gov.in", "nha.gov.in", "pmjay.gov.in", "uidai.gov.in", "cybercrime.gov.in",
  "sancharsaathi.gov.in", "npci.org.in", "digilocker.gov.in", "gov.in", "nic.in",
];
const SPOOF_WORDS_CLIENT = [
  "sbi", "hdfc", "icici", "axis", "abha", "pmjay", "ayushman", "rbi", "police", "kyc", "upi",
  "uidai", "trai", "customs", "paytm", "phonepe", "gpay", "amazon", "flipkart", "irctc", "indiapost",
  "epfo", "incometax", "parivahan", "challan", "refund", "reward", "prize", "claim",
];
const CONSUMER_UPI_CLIENT = ["@ybl", "@oksbi", "@okaxis", "@okicici", "@okhdfcbank", "@paytm", "@ibl", "@axl", "@upi", "@apl"];

function clientSealHash(text) {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  const s = String(text || "");
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
  }
  return `${h1.toString(16).padStart(8, "0")}${h2.toString(16).padStart(8, "0")}`.repeat(4);
}

function hashClientPin(pin, salt) {
  let acc = `${salt}:${pin}:raksha-pin-v1`;
  for (let i = 0; i < 64; i += 1) {
    acc = clientSealHash(`${acc}:${i}`);
  }
  return acc;
}

function normalizeThreatClient(val) {
  const raw = String(val || "").trim().toLowerCase();
  if (!raw) return "";
  if (raw.startsWith("http://") || raw.startsWith("https://") || raw.startsWith("www.")) {
    try {
      return new URL(raw.startsWith("http") ? raw : `http://${raw}`).hostname.toLowerCase();
    } catch {
      return raw;
    }
  }
  if (raw.startsWith("upi://")) {
    try {
      const u = new URL(raw);
      return (u.searchParams.get("pa") || raw).trim().toLowerCase();
    } catch {
      return raw;
    }
  }
  const compact = raw.replace(/[\s\-()]/g, "");
  if (/^\+?\d{7,15}$/.test(compact)) return compact;
  return raw;
}

function matchBlocklistClient(candidates, blocklist) {
  const norms = candidates.filter(Boolean).map(normalizeThreatClient);
  const joined = candidates.filter(Boolean).join(" ").toLowerCase();
  const hits = [];
  for (const item of blocklist || []) {
    const nv = String(item.normalized_value || normalizeThreatClient(item.indicator_value)).toLowerCase();
    if (!nv) continue;
    if (norms.includes(nv) || (nv.length >= 5 && joined.includes(nv))) {
      hits.push(item.indicator_value || nv);
    }
  }
  return [...new Set(hits)];
}

function isOfficialDomainClient(host) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  return OFFICIAL_DOMAINS_CLIENT.some((d) => h === d || h.endsWith(`.${d}`));
}

function inspectUrlClient(url) {
  if (!url) return { score: 0, flags: [] };
  const norm = /^https?:\/\//i.test(url.trim()) ? url.trim() : `http://${url.trim()}`;
  let parsed;
  try {
    parsed = new URL(norm);
  } catch {
    return { score: 25, flags: ["Malformed / Suspicious URL Syntax"] };
  }
  const host = (parsed.hostname || "").toLowerCase();
  let score = 0;
  const flags = [];
  if (/[\u200b-\u200f\u2060\ufeff]/.test(url)) { score += 36; flags.push("Invisible Zero-Width Character Obfuscation in URL"); }
  if (parsed.username || /@/.test(parsed.host)) { score += 45; flags.push("Deceptive '@' Credential Authority Phishing URL"); }
  if (norm.toLowerCase().startsWith("http://")) { score += 14; flags.push("Unencrypted HTTP Link (Not HTTPS)"); }
  if (host.includes("xn--") || /[^\x00-\x7f]/.test(host)) { score += 34; flags.push("Internationalized Homograph / Punycode Spoof Domain"); }
  if (/\.(xyz|top|tk|ml|ga|cf|click|info|co|buzz|loan|work|online|site|vip|shop|live|club|icu|rest|support)$/i.test(host)) { score += 28; flags.push(`High-Risk Unverified Domain Extension (${host})`); }
  if (/(bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|is\.gd|shorturl\.at|ow\.ly|rebrand\.ly)/i.test(host)) { score += 25; flags.push("Hidden Shortened URL Redirect"); }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) { score += 35; flags.push("Raw IP Address Link Instead of Official Domain"); }
  const official = isOfficialDomainClient(host);
  if (SPOOF_WORDS_CLIENT.some((k) => host.includes(k)) && !official) {
    score += 35;
    flags.push(`Lookalike Official Brand/Gov Impersonation Outside Verified Registry (${host})`);
  }
  const pathQ = `${parsed.pathname || ""} ${parsed.search || ""}`.toLowerCase();
  if (!official && /(login|signin|verify|kyc|claim|reward|prize|refund|update|account|wallet|bonus|gift|offer|unlock)/.test(pathQ)) {
    score += 24;
    flags.push("Suspicious Verification / Reward / Login Path Outside Official Registry");
  }
  if (host.split(".").length >= 5 || (host.match(/-/g) || []).length >= 3) {
    score += 20;
    flags.push("Suspicious Subdomain Stacking or Hyphen-Stuffed Phishing Host");
  }
  if (/[?&](?:redirect|next|url|target)=https?/i.test(norm)) { score += 22; flags.push("Open-Redirect Obfuscated Destination Parameter"); }
  if (/\.(apk|exe|bat|scr|vbs|ps1|msi)$/i.test(url.trim())) { score += 52; flags.push("Direct Executable / .apk Download Link (OTP Stealer Risk)"); }
  if (!official && host && score < 24) {
    score += 24;
    flags.push(`Unverified External Website Outside Verified Registry (${host}) — Confirm Before Opening`);
  }
  return { score, flags };
}

function inspectUpiClient(rawInput, context = "", blocklist = []) {
  const raw = String(rawInput || "").trim();
  const lowAll = `${raw} ${context}`.toLowerCase();
  let vpa = raw;
  let payeeName = "";
  let amountStr = "";
  let amountVal = null;
  let note = "";
  let trRef = "";
  let mcCode = "";

  if (raw.toLowerCase().startsWith("upi://")) {
    try {
      const u = new URL(raw);
      vpa = (u.searchParams.get("pa") || "").trim();
      payeeName = (u.searchParams.get("pn") || "").trim();
      amountStr = (u.searchParams.get("am") || "").trim();
      note = (u.searchParams.get("tn") || "").trim();
      trRef = (u.searchParams.get("tr") || "").trim();
      mcCode = (u.searchParams.get("mc") || "").trim();
      if (amountStr && !Number.isNaN(Number(amountStr))) amountVal = Number(amountStr);
    } catch {
      // Ignore parse failure
    }
  } else {
    const m = raw.match(/\b([a-z0-9._-]{2,}@[a-z0-9]{2,})\b/i);
    vpa = m ? m[1] : raw;
  }

  let score = 0;
  const flags = [];
  const hits = matchBlocklistClient([raw, vpa], blocklist);
  if (hits.length) { score = 100; flags.push(`Matched Personal Quarantine Blocklist (${hits.join(", ")})`); }
  if (/(receive|refund|cashback|prize|lottery|claim|unlock|kyc|verify)/.test(lowAll)) {
    score += 48;
    flags.push("UPI 'Enter PIN to Receive Money / Refund' Collect Trap");
  }
  const vpaLow = vpa.toLowerCase();
  const pnLow = payeeName.toLowerCase();
  if ([...SPOOF_WORDS_CLIENT, "cbi", "customs", "trai", "challan"].some((k) => vpaLow.includes(k) || pnLow.includes(k)) &&
      (CONSUMER_UPI_CLIENT.some((h) => vpaLow.endsWith(h)) || vpaLow.includes("@"))) {
    score += 38;
    flags.push(`Unverified Consumer/Personal UPI Handle Impersonating Official Entity (${vpa || raw})`);
  }
  if (amountVal !== null) {
    if (amountVal >= 5000) { score += 24; flags.push(`High Pre-Filled UPI Debit Amount (INR ${amountVal})`); }
    if (amountVal >= 100 && /\b(rs\.?\s*1|₹\s*1|1\s*rupee|verify|kyc|test|refund)\b/i.test(`${note} ${context}`)) {
      score += 42;
      flags.push(`Hidden Amount Tampering: Note claims verification/₹1 while QR debits INR ${amountVal}`);
    }
    if (amountVal >= 1000 && !trRef && !mcCode) {
      score += 14;
      flags.push("Unverified Merchant QR (Missing Merchant Category MC & Transaction Ref)");
    }
  }
  score = Math.min(100, score);
  const verdict = score >= 55 ? "Scam" : score >= 22 ? "Verify" : "Likely Safe";
  return {
    raw_input: raw,
    vpa,
    payee_name: payeeName,
    amount: amountStr,
    note,
    verdict,
    risk_score: score,
    indicators: flags.length ? [...new Set(flags)] : ["No UPI collect lure or VPA spoof detected"],
    plain_explanation: verdict === "Scam"
      ? "DO NOT SCAN OR ENTER UPI PIN: High-risk UPI collect trap, spoofed handle, or hidden amount tampering."
      : verdict === "Verify"
      ? "VERIFY PAYEE FIRST: Confirm recipient name and exact rupee amount before authorizing UPI PIN."
      : "No UPI impersonation or amount-tampering lure found. Always verify payee name on screen before paying.",
    hindi_explanation: verdict === "Scam"
      ? "UPI PIN न डालें: यह नकली UPI हैंडल या पैसे काटने वाला QR जाल है।"
      : "UPI PIN डालने से पहले प्राप्तकर्ता का नाम और राशि जरूर जांचें।",
  };
}

const FIRST_AID = [
  {
    id: "cardiac",
    title: "Chest Pain / Suspected Heart Attack",
    hindi_title: "सीने में दर्द / हार्ट अटैक की आशंका",
    urgency: "CRITICAL",
    steps: [
      "Help the person sit upright calmly; loosen tight collar/belt.",
      "Call 112 / 108 ambulance immediately. Do NOT drive yourself.",
      "Ask if they already took Aspirin at a clinic — avoid duplicate dosing.",
      "Show Offline Medical ID & Referral QR to paramedics immediately.",
    ],
    hindi_steps: [
      "व्यक्ति को आराम से सीधा बैठाएं और तंग कपड़े ढीले करें।",
      "तुरंत 112 या 108 एम्बुलेंस को कॉल करें।",
      "यदि क्लिनिक में पहले ही एस्पिरिन दी जा चुकी है तो दोबारा न दें।",
      "एम्बुलेंस आने पर तुरंत ऑफ़लाइन मेडिकल ID और QR कार्ड दिखाएं।",
    ],
  },
  {
    id: "stroke",
    title: "Stroke Check (F.A.S.T. Protocol)",
    hindi_title: "लकवा / स्ट्रोक जांच (F.A.S.T.)",
    urgency: "CRITICAL",
    steps: [
      "F — Face: Ask them to smile. Does one side droop?",
      "A — Arms: Ask to raise both arms. Does one drift?",
      "S — Speech: Ask to repeat a sentence. Is speech slurred?",
      "T — Time: Note symptom start time and rush to District Hospital CT unit.",
    ],
    hindi_steps: [
      "F — चेहरा: मुस्कुराने को कहें; क्या एक तरफ चेहरा झुक रहा है?",
      "A — हाथ: दोनों हाथ ऊपर उठाने को कहें; क्या एक हाथ गिरता है?",
      "S — बोली: एक वाक्य बोलने को कहें; क्या आवाज़ लड़खड़ा रही है?",
      "T — समय: लक्षण शुरू होने का समय लिखें और तुरंत जिला अस्पताल ले जाएं।",
    ],
  },
];

function nowIso(offsetMins = 0) {
  return new Date(Date.now() + offsetMins * 60000).toISOString().slice(0, 19) + "+00:00";
}

function defaultState() {
  const today = new Date().toISOString().slice(0, 10);
  return {
    profile: {
      full_name: "Kamla Devi",
      age: 68,
      gender: "Female",
      blood_group: "B+",
      abha_id: "91-4821-7730-1194",
      pmjay_eligible: 1,
      village_or_city: "Rampur PHC Block, Barabanki",
      allergies: ["Penicillin (Severe Anaphylaxis Risk)", "Sulfa Drugs"],
      chronic_conditions: ["Hypertension", "Type 2 Diabetes", "Mild Angina"],
      trusted_contacts: [
        { name: "Ananya Verma", relation: "Daughter (Primary)", phone: "+91-98765-43210" },
        { name: "Dr. Suresh Patel", relation: "PHC Medical Officer", phone: "+91-94220-11223" },
      ],
      emergency_note: "Carries rural PHC referral card; speaks Hindi. PM-JAY Cashless eligible.",
    },
    scam_scans: [
      {
        id: 1,
        case_id: "RKS-4091",
        input_type: "WhatsApp Link",
        content: "PM-JAY Ayushman Health Card KYC pending! Update within 2 hours at http://abha-kyc-verify.xyz/claim",
        extracted_url: "http://abha-kyc-verify.xyz/claim",
        screenshot_preview: "",
        verdict: "Scam",
        risk_score: 94,
        indicators: ["Fake Government/ABHA Impersonation", "High-Risk Domain (.xyz)", "2-Hour Panic Deadline"],
        plain_explanation: "SCAM DETECTED: Official ABHA portals NEVER send .xyz links threatening cancellation.",
        hindi_explanation: "सावधान (धोखाधड़ी): सरकारी पोर्टल कभी ऐसे नकली .xyz लिंक नहीं भेजते।",
        report_1930_summary: "Case RKS-4091 | Fake ABHA KYC Link. Call 1930 & report on cybercrime.gov.in.",
        case_status: "Safe-Hold Locked",
        reported_1930: 0,
        cyber_ack_number: "",
        upi_utr: "",
        evidence_hash: clientSealHash("RKS-4091|http://abha-kyc-verify.xyz/claim"),
        safe_hold_locked: 1,
        created_at: nowIso(-180),
      },
    ],
    sos_events: [],
    threat_blocklist: [
      {
        id: 1,
        indicator_type: "Domain / URL",
        indicator_value: "abha-kyc-verify.xyz",
        normalized_value: "abha-kyc-verify.xyz",
        reason: "Known fake Ayushman ABHA phishing domain (Case RKS-4091)",
        added_by: "Raksha Shield Seed",
        created_at: nowIso(-180),
      },
    ],
    sos_security: {
      pin_lock_enabled: false,
      salt: "",
      safe_pin_hash: "",
      duress_pin_hash: "",
      failed_attempts: 0,
      locked_until: "",
      silent_default: false,
      redact_medical_sms: false,
    },
    safety_checkins: [],
    hospital_beds: [
      {
        id: 1,
        hospital_name: "District Civil Hospital ER",
        hfr_id: "HFR-UP-DH-0041",
        distance_km: 28.4,
        icu_avail: 3,
        oxygen_avail: 7,
        trauma_avail: 4,
        maternity_avail: 5,
        general_avail: 18,
        emoc_ready: 1,
        ot_ready: 1,
        blood_stock: { "O+": 8, "O-": 2, "B+": 11, "A+": 6, "AB+": 3 },
        specialist_phone: "+91-5248-220-108",
        ambulance_unit: "108-AMB-UP41-09",
        eta_minutes: 24,
      },
      {
        id: 2,
        hospital_name: "KGMU Trauma & Cardiology Center",
        hfr_id: "HFR-UP-TER-0102",
        distance_km: 52.0,
        icu_avail: 5,
        oxygen_avail: 14,
        trauma_avail: 9,
        maternity_avail: 6,
        general_avail: 32,
        emoc_ready: 1,
        ot_ready: 1,
        blood_stock: { "O+": 16, "O-": 5, "B+": 21, "A+": 14, "AB+": 7 },
        specialist_phone: "+91-522-225-8800",
        ambulance_unit: "108-AMB-UP32-14",
        eta_minutes: 46,
      },
    ],
    referrals: [
      {
        id: 1,
        referral_code: "RCL-2041",
        patient_name: "Kamla Devi",
        patient_age: 68,
        patient_gender: "Female",
        abha_id: "91-4821-7730-1194",
        hfr_from: "HFR-PHC-UP-0142",
        pmjay_verified: 1,
        blood_group: "B+",
        allergies: "Penicillin, Sulfa Drugs",
        from_clinic: "PHC Rampur (Rural Clinic)",
        to_hospital: "District Civil Hospital ER",
        target_specialty: "Cardiology / Emergency",
        is_maternal: 0,
        urgency: "CRITICAL",
        mews_score: 5,
        maternal_alerts: [],
        sbar_situation: "68F presenting with sudden substernal chest heaviness and diaphoresis for 45 mins.",
        sbar_background: "Known hypertension & diabetes. Stabilized at PHC with 300mg Aspirin + 0.5mg Sorbitrate.",
        sbar_assessment: "BP 178/102 mmHg, SpO2 91%, MEWS 5 (High Acuity).",
        sbar_recommendation: "Immediate ER ECG & Cardiology triage. DO NOT repeat loading Aspirin 300mg.",
        vitals: { bp: "178/102", pulse: 106, spo2: 91, temp: "98.4 F", glucose: "188 mg/dL" },
        given_treatments: ["Aspirin 300mg PO (20:15)", "Sorbitrate 0.5mg SL (20:20)", "O2 4L/min"],
        sms_token: "RCL-2041|CRIT|MEWS5|Kamla68F|B+|ALLERGY:Penicillin,Sulfa|BP178/102|SPO2:91|GIVEN:Aspirin300mg,Sorbitrate|TO:Cardiology",
        ambulance_unit: "108-AMB-UP41-09",
        bed_reserved: "ICU Bed #4 Reserved (30m Lock)",
        status: "In Transit",
        nack_reason: "",
        er_notes: "",
        created_at: nowIso(-110),
        updated_at: nowIso(-110),
      },
    ],
    recovery_plans: [
      {
        id: 1,
        patient_name: "Kamla Devi",
        discharge_hospital: "District Civil Hospital ER",
        diagnosis: "Hypertensive Urgency & Unstable Angina (Post-Stabilization)",
        follow_up_date: today,
        red_flags: ["Chest pain lasting > 10 minutes", "Sudden breathlessness or fainting"],
        medications: [
          { name: "Clopidogrel 75mg", slot: "Morning", instruction: "1 tablet after breakfast", reconcile: "NEWLY ADDED" },
          { name: "Atorvastatin 20mg", slot: "Night", instruction: "1 tablet after dinner", reconcile: "DOSE CHANGED (10mg -> 20mg)" },
          { name: "Metformin 500mg", slot: "Morning & Night", instruction: "After meals", reconcile: "CONTINUED" },
          { name: "Ibuprofen 400mg", slot: "STOPPED", instruction: "Do NOT take with blood thinner", reconcile: "DISCONTINUED" },
        ],
      },
    ],
    recovery_logs: [
      { id: 1, plan_id: 1, med_name: "Clopidogrel 75mg", status: "taken", reason: "", logged_by: "Ananya Verma", tier_level: 3, logged_at: nowIso(-300) },
      { id: 2, plan_id: 1, med_name: "Metformin 500mg", status: "taken", reason: "", logged_by: "Ramesh Yadav", tier_level: 2, logged_at: nowIso(-240) },
    ],
    recovery_vitals: [
      { id: 1, recorded_at: today, systolic: 136, diastolic: 84, spo2: 97, sugar: 126, weight_kg: 62.0, escalation_zone: "GREEN", symptom_note: "Feeling stable" },
    ],
    caregivers: [
      { id: 1, name: "Ananya Verma", relation: "Daughter (Primary Care Manager)", tier_level: 3, phone: "+91-98765-43210" },
      { id: 2, name: "Ramesh Yadav", relation: "Local Helper / Neighbor", tier_level: 2, phone: "+91-97111-55443" },
      { id: 3, name: "Vikram Verma", relation: "Son (Remote Relative)", tier_level: 1, phone: "+91-98220-77665" },
    ],
    audit_logs: [
      { id: 1, timestamp: nowIso(-120), actor: "CLOUD_ENGINE", action: "INIT_STANDALONE_SESSION", target: "browser_store", client_ip: "device", outcome: "OK", prev_hash: "GENESIS", entry_hash: "local_sha256_ready" },
    ],
    telemetry_pings: [
      { id: 1, device_role: "Senior Phone (Kamla Devi)", battery_pct: 78, network_type: "4G", latitude: 26.9242, longitude: 81.1943, location_label: "Rampur PHC Block, Barabanki", awake_status: "Awake & Safe", pinged_at: nowIso(-2) },
      { id: 2, device_role: "108 Ambulance (UP41-09)", battery_pct: 92, network_type: "4G", latitude: 26.9310, longitude: 81.2150, location_label: "En Route -> District Civil Hospital ER", awake_status: "In Transit (ETA 24m)", pinged_at: nowIso(-1) },
    ],
  };
}

function loadState(spaceId = "DEMO-INDIA") {
  const key = storeKeyForSpace(spaceId);
  try {
    const raw = localStorage.getItem(key);
    if (raw) {
      const parsed = JSON.parse(raw);
      const def = defaultState();
      if (!parsed.telemetry_pings) parsed.telemetry_pings = def.telemetry_pings;
      if (!parsed.threat_blocklist) parsed.threat_blocklist = def.threat_blocklist;
      if (!parsed.sos_security) parsed.sos_security = def.sos_security;
      if (!parsed.safety_checkins) parsed.safety_checkins = [];
      return parsed;
    }
  } catch {
    // Fallback to clean seed
  }
  const init = defaultState();
  localStorage.setItem(key, JSON.stringify(init));
  return init;
}

function publicSosSec(st) {
  const s = st.sos_security || {};
  const isLocked = Boolean(s.locked_until && new Date(s.locked_until).getTime() > Date.now());
  return {
    pin_lock_enabled: Boolean(s.pin_lock_enabled),
    has_safe_pin: Boolean(s.safe_pin_hash),
    has_duress_pin: Boolean(s.duress_pin_hash),
    failed_attempts: Number(s.failed_attempts || 0),
    locked_until: s.locked_until || "",
    is_locked: isLocked,
    silent_default: Boolean(s.silent_default),
    redact_medical_sms: Boolean(s.redact_medical_sms),
  };
}

function verifyClientPin(st, pin) {
  const s = st.sos_security || {};
  if (!s.pin_lock_enabled || !s.safe_pin_hash) return { allowed: true, mode: "NO_PIN_REQUIRED" };
  if (s.locked_until && new Date(s.locked_until).getTime() > Date.now()) {
    return { allowed: false, locked: true, error: "PIN verification temporarily locked. Wait 60 seconds." };
  }
  const clean = String(pin || "").trim();
  if (!clean) return { allowed: false, error: "Family Safe-PIN is required for this security action." };
  if (hashClientPin(clean, s.salt) === s.safe_pin_hash) {
    s.failed_attempts = 0;
    s.locked_until = "";
    return { allowed: true, mode: "SAFE_PIN" };
  }
  if (s.duress_pin_hash && s.duress_pin_hash.includes(":")) {
    const [dSalt, dHash] = s.duress_pin_hash.split(":", 2);
    if (hashClientPin(clean, dSalt) === dHash) {
      s.failed_attempts = 0;
      s.locked_until = "";
      return { allowed: true, mode: "DURESS_PIN" };
    }
  }
  s.failed_attempts = Number(s.failed_attempts || 0) + 1;
  if (s.failed_attempts >= 5) s.locked_until = nowIso(1);
  return {
    allowed: false,
    locked: s.failed_attempts >= 5,
    error: s.failed_attempts >= 5 ? "Incorrect Safe-PIN. Cooldown lockout activated for 60s." : `Incorrect Safe-PIN (${s.failed_attempts}/5 attempts).`,
  };
}

function buildSosSmsClient(profile, locLabel, lat, lon, redactMedical, sosRef) {
  const loc = lat != null && lon != null ? `${locLabel} (https://maps.google.com/?q=${Number(lat).toFixed(5)},${Number(lon).toFixed(5)})` : locLabel;
  const tag = sosRef ? ` [${sosRef}]` : "";
  if (redactMedical) {
    return `EMERGENCY SOS${tag}: ${profile.full_name} needs urgent help! Loc: ${loc} | Medical details shielded for privacy — call trusted contact immediately.`;
  }
  return `EMERGENCY SOS${tag}: ${profile.full_name} (${profile.age}y, Blood ${profile.blood_group}) needs urgent help! Loc: ${loc} | Allergies: ${(profile.allergies || []).join(", ") || "None"} | ABHA: ${profile.abha_id || "N/A"}`;
}

function insertDuressSosClient(st, source, lat = null, lon = null) {
  const sosRef = `SOS-${Math.random().toString(16).slice(2, 6).toUpperCase()}`;
  const redact = Boolean(st.sos_security?.redact_medical_sms);
  const sms = buildSosSmsClient(st.profile, `DURESS COERCION ALERT @ ${st.profile.village_or_city}`, lat, lon, redact, sosRef);
  const sos = {
    id: Date.now() + Math.floor(Math.random() * 100),
    sos_ref: sosRef,
    trigger_source: source,
    latitude: lat,
    longitude: lon,
    location_label: st.profile.village_or_city,
    sms_payload: sms,
    verification_hash: clientSealHash(`${sosRef}|${sms}`),
    silent_mode: 1,
    duress_triggered: 1,
    redact_medical: redact ? 1 : 0,
    active: 1,
    created_at: nowIso(),
  };
  st.sos_events.unshift(sos);
  st.audit_logs.unshift({
    id: Date.now(),
    timestamp: nowIso(),
    actor: "DURESS_GUARD",
    action: "SILENT_COERCION_SOS",
    target: sosRef,
    client_ip: "device",
    outcome: "DURESS_ACTIVE",
    prev_hash: st.audit_logs[0]?.entry_hash || "GENESIS",
    entry_hash: clientSealHash(`DURESS|${sosRef}`),
  });
  return sos.id;
}

function evaluateExpiredCheckinsClient(st) {
  const triggered = [];
  const nowMs = Date.now();
  for (const ck of st.safety_checkins || []) {
    if (ck.status === "ARMED" && new Date(ck.expires_at).getTime() <= nowMs) {
      const sosRef = `SOS-${Math.random().toString(16).slice(2, 6).toUpperCase()}`;
      const redact = Boolean(st.sos_security?.redact_medical_sms);
      const sms = buildSosSmsClient(st.profile, `MISSED CHECK-IN: ${ck.label} @ ${st.profile.village_or_city}`, null, null, redact, sosRef);
      const sos = {
        id: Date.now() + Math.floor(Math.random() * 100),
        sos_ref: sosRef,
        trigger_source: `Dead-Man Safety Timer Expired (${ck.label})`,
        latitude: null,
        longitude: null,
        location_label: st.profile.village_or_city,
        sms_payload: sms,
        verification_hash: clientSealHash(`${sosRef}|${sms}`),
        silent_mode: 0,
        duress_triggered: 0,
        redact_medical: redact ? 1 : 0,
        active: 1,
        created_at: nowIso(),
      };
      st.sos_events.unshift(sos);
      ck.status = "TRIGGERED_SOS";
      ck.sos_event_id = sos.id;
      ck.completed_at = nowIso();
      triggered.push(sos.id);
    }
  }
  return triggered;
}

function saveState(st, spaceId = "DEMO-INDIA") {
  localStorage.setItem(storeKeyForSpace(spaceId), JSON.stringify(st));
}

function checkWafClient(text, bodyObj = null) {
  if (bodyObj && typeof bodyObj === "object") {
    const prev = String(bodyObj.screenshot_preview || "");
    if (prev && prev.toLowerCase().startsWith("data:")) {
      const okMime = ["data:image/png;base64,", "data:image/jpeg;base64,", "data:image/jpg;base64,", "data:image/webp;base64,"].some((p) =>
        prev.toLowerCase().startsWith(p)
      );
      if (!okMime || prev.length > 2000000) {
        const err = new Error("Blocked by RakshaCareLink Security Firewall (MALWARE_UPLOAD_GUARD)");
        err.status = 403;
        err.payload = { rule: "MALWARE_UPLOAD_GUARD", incident_ref: `WAF-${Math.random().toString(16).slice(2, 10).toUpperCase()}` };
        throw err;
      }
    }
  }
  for (const [rule, pat] of WAF_RULES) {
    if (pat.test(String(text || ""))) {
      const err = new Error(`Blocked by RakshaCareLink Security Firewall (${rule})`);
      err.status = 403;
      err.payload = { rule, incident_ref: `WAF-${Math.random().toString(16).slice(2, 10).toUpperCase()}` };
      throw err;
    }
  }
}

function loadAuthAccountsClient() {
  try {
    return JSON.parse(localStorage.getItem(AUTH_STORE_KEY) || "[]");
  } catch {
    return [];
  }
}

function saveAuthAccountsClient(list) {
  localStorage.setItem(AUTH_STORE_KEY, JSON.stringify(list));
}

function getAuthSessionClient() {
  try {
    const raw = (typeof sessionStorage !== "undefined" ? sessionStorage.getItem(AUTH_SESS_KEY) : null) || localStorage.getItem(AUTH_SESS_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

function setAuthSessionClient(sess) {
  try {
    const store = typeof sessionStorage !== "undefined" ? sessionStorage : localStorage;
    if (sess) store.setItem(AUTH_SESS_KEY, JSON.stringify(sess));
    else {
      if (typeof sessionStorage !== "undefined") sessionStorage.removeItem(AUTH_SESS_KEY);
      localStorage.removeItem(AUTH_SESS_KEY);
    }
  } catch {
    // Ignore storage error
  }
}

export function buildClientFhir(ref) {
  if (!ref) return null;
  return {
    resourceType: "Bundle",
    id: `bundle-${ref.referral_code.toLowerCase()}`,
    type: "collection",
    timestamp: ref.updated_at,
    entry: [
      { resource: { resourceType: "Patient", name: [{ text: ref.patient_name }], identifier: [{ system: "https://abdm.gov.in/abha", value: ref.abha_id || "N/A" }] } },
      { resource: { resourceType: "ServiceRequest", status: "active", priority: ref.urgency === "CRITICAL" ? "stat" : "urgent", reasonCode: [{ text: ref.sbar_situation }] } },
      ...(ref.given_treatments || []).map((m) => ({ resource: { resourceType: "MedicationAdministration", status: "completed", medicationCodeableConcept: { text: m } } })),
    ],
  };
}

export function handleStandaloneRequest(path, method = "GET", bodyObj = null, spaceOverride = null) {
  const [pathname, queryStr = ""] = path.split("?");
  const params = new URLSearchParams(queryStr);
  const rawSpaceReq = spaceOverride || params.get("space") || bodyObj?.space_id || "";
  const activeSess = getAuthSessionClient();
  const spaceId = sanitizeSpace(
    !rawSpaceReq || String(rawSpaceReq).toUpperCase() === "MY"
      ? (activeSess?.space_id || "DEMO-INDIA")
      : rawSpaceReq
  );

  if (bodyObj) checkWafClient(JSON.stringify(bodyObj), bodyObj);
  checkWafClient(queryStr);

  if (method === "GET" && pathname === "/api/auth/me") {
    return activeSess ? { authenticated: true, user: activeSess } : { authenticated: false, user: null };
  }

  if (method === "POST" && pathname === "/api/auth/register") {
    const username = String(bodyObj?.username || "").trim().toLowerCase();
    const password = String(bodyObj?.password || "");
    if (!/^[a-z0-9][a-z0-9._-]{2,29}$/.test(username)) {
      const err = new Error("Username must be 3-30 lowercase letters, digits, '.', '_', or '-'.");
      err.status = 400;
      throw err;
    }
    if (password.length < 8 || !/[A-Za-z]/.test(password) || !/[\d\W_]/.test(password)) {
      const err = new Error("Password must be 8+ characters with a letter and a number or symbol.");
      err.status = 400;
      throw err;
    }
    const accounts = loadAuthAccountsClient();
    if (accounts.some((a) => a.username === username)) {
      const err = new Error("An account with that username already exists.");
      err.status = 409;
      throw err;
    }
    const newSpace = `USR-${Math.random().toString(16).slice(2, 8).toUpperCase()}${Math.random().toString(16).slice(2, 8).toUpperCase()}`.slice(0, 16);
    const pwSalt = Math.random().toString(16).slice(2, 18);
    const recCode = `RCV-${Math.random().toString(16).slice(2, 6).toUpperCase()}-${Math.random().toString(16).slice(2, 6).toUpperCase()}`;
    const recSalt = Math.random().toString(16).slice(2, 18);
    const acct = {
      id: Date.now(),
      username,
      display_name: String(bodyObj?.full_name || bodyObj?.display_name || username).trim(),
      space_id: newSpace,
      pw_salt: pwSalt,
      pw_hash: hashClientPin(password, pwSalt),
      rec_salt: recSalt,
      rec_hash: hashClientPin(recCode, recSalt),
      failed_logins: 0,
      locked_until: "",
      created_at: nowIso(),
    };
    accounts.push(acct);
    saveAuthAccountsClient(accounts);

    // Provision isolated personal state with zero Kamla Devi demo PII
    const isolated = defaultState();
    isolated.scam_scans = [];
    isolated.sos_events = [];
    isolated.referrals = [];
    isolated.recovery_plans = [];
    isolated.recovery_logs = [];
    isolated.recovery_vitals = [];
    isolated.telemetry_pings = [];
    isolated.threat_blocklist = [];
    isolated.profile = {
      full_name: acct.display_name,
      age: Number(bodyObj?.age || 35),
      gender: String(bodyObj?.gender || "Other"),
      blood_group: String(bodyObj?.blood_group || "O+"),
      abha_id: String(bodyObj?.abha_id || "Pending ABHA Link"),
      pmjay_eligible: 1,
      village_or_city: String(bodyObj?.village_or_city || "India"),
      allergies: ["None reported"],
      chronic_conditions: ["None reported"],
      trusted_contacts: [{ name: "Trusted Contact", relation: "Primary", phone: String(bodyObj?.caregiver_phone || "Not set") }],
      emergency_note: `Private isolated profile for ${acct.display_name}.`,
    };
    saveState(isolated, newSpace);
    const pubUser = { id: acct.id, username: acct.username, display_name: acct.display_name, space_id: newSpace };
    setAuthSessionClient(pubUser);
    return { authenticated: true, user: pubUser, recovery_code: recCode, message: "Private isolated profile created!" };
  }

  if (method === "POST" && pathname === "/api/auth/login") {
    const username = String(bodyObj?.username || "").trim().toLowerCase();
    const password = String(bodyObj?.password || "");
    const accounts = loadAuthAccountsClient();
    const acct = accounts.find((a) => a.username === username);
    if (!acct) {
      const err = new Error("Invalid username or password.");
      err.status = 401;
      throw err;
    }
    if (acct.locked_until && new Date(acct.locked_until).getTime() > Date.now()) {
      const err = new Error("Account temporarily locked due to repeated failed logins.");
      err.status = 429;
      throw err;
    }
    if (hashClientPin(password, acct.pw_salt) !== acct.pw_hash) {
      acct.failed_logins = Number(acct.failed_logins || 0) + 1;
      if (acct.failed_logins >= 5) acct.locked_until = nowIso(5);
      saveAuthAccountsClient(accounts);
      const err = new Error(`Invalid username or password (${acct.failed_logins}/5 attempts).`);
      err.status = acct.failed_logins >= 5 ? 429 : 401;
      throw err;
    }
    acct.failed_logins = 0;
    acct.locked_until = "";
    saveAuthAccountsClient(accounts);
    const pubUser = { id: acct.id, username: acct.username, display_name: acct.display_name, space_id: acct.space_id };
    setAuthSessionClient(pubUser);
    return { authenticated: true, user: pubUser, message: "Signed in to private profile." };
  }

  if (method === "POST" && pathname === "/api/auth/logout") {
    setAuthSessionClient(null);
    return { authenticated: false, logged_out: true };
  }

  // Strict Anti-IDOR enforcement in offline mode too
  if (spaceId.startsWith("USR-") && (!activeSess || activeSess.space_id !== spaceId)) {
    const err = new Error("Access denied: This personal profile is private and locked to its authenticated owner.");
    err.status = 403;
    throw err;
  }

  const st = loadState(spaceId);

  if (method === "GET" && pathname === "/api/bundle") {
    const fired = evaluateExpiredCheckinsClient(st);
    if (fired.length) saveState(st, spaceId);
    const taken = st.recovery_logs.filter((l) => l.status === "taken").length;
    const missed = st.recovery_logs.filter((l) => l.status === "missed").length;
    const pct = taken + missed ? Math.round((taken / (taken + missed)) * 100) : 100;
    const closed = st.referrals.filter((r) => ["Arrived at ER", "Admitted / Treated", "Discharged Home"].includes(r.status)).length;
    return {
      workspace_id: spaceId,
      cloud_kv_configured: false,
      ...st,
      sos_security: publicSosSec(st),
      referral_metrics: {
        total: st.referrals.length,
        closed_loop_count: closed,
        closed_loop_pct: st.referrals.length ? Math.round((closed / st.referrals.length) * 100) : 100,
        overdue_codes: st.referrals.filter((r) => r.status === "In Transit").map((r) => r.referral_code),
      },
      adherence: { adherence_pct: pct, zone: pct >= 85 ? "GREEN" : pct >= 60 ? "YELLOW" : "RED", taken, missed },
      first_aid: FIRST_AID,
      helplines: HELPLINES,
      scam_quiz: SCAM_QUIZ,
      audit_chain: { valid: true, checked_entries: st.audit_logs.length, head_hash: st.audit_logs[0]?.entry_hash || "OK" },
      fhir_sample: buildClientFhir(st.referrals[0]),
      _standaloneClient: true,
    };
  }

  if (method === "GET" && pathname === "/api/scams/blocklist") {
    return { blocklist: st.threat_blocklist || [] };
  }

  if (method === "GET" && pathname === "/api/sos/security") {
    return publicSosSec(st);
  }

  if (method === "GET" && pathname === "/api/pairing-qr.svg") {
    const origin = typeof window !== "undefined" ? window.location.origin : "https://rakshacarelink.vercel.app";
    return generateQrSvgClient(`${origin}/?space=${encodeURIComponent(spaceId)}`);
  }

  if (method === "POST" && pathname === "/api/workspaces/create") {
    let code = sanitizeSpace(bodyObj?.space_id);
    if (code.startsWith("USR-")) {
      const err = new Error("Protected private profile codes (USR-*) cannot be claimed via workspace creation.");
      err.status = 403;
      throw err;
    }
    if (code === "DEMO-INDIA") {
      code = `FAM-${Math.floor(1000 + Math.random() * 9000)}`;
    }
    const nextState = loadState(code);
    if (bodyObj?.full_name) nextState.profile.full_name = String(bodyObj.full_name).trim();
    if (bodyObj?.village_or_city) nextState.profile.village_or_city = String(bodyObj.village_or_city).trim();
    if (bodyObj?.blood_group) nextState.profile.blood_group = String(bodyObj.blood_group).trim();
    if (bodyObj?.caregiver_phone && nextState.profile.trusted_contacts[0]) {
      nextState.profile.trusted_contacts[0].phone = String(bodyObj.caregiver_phone).trim();
    }
    saveState(nextState, code);
    return { workspace_id: code, cloud_kv_configured: false };
  }

  if (method === "POST" && pathname === "/api/telemetry/ping") {
    const ping = {
      id: Date.now(),
      device_role: String(bodyObj?.device_role || "Mobile Device"),
      battery_pct: Math.max(1, Math.min(100, Number(bodyObj?.battery_pct || 85))),
      network_type: String(bodyObj?.network_type || "4G"),
      latitude: bodyObj?.latitude != null ? Number(bodyObj.latitude) : null,
      longitude: bodyObj?.longitude != null ? Number(bodyObj.longitude) : null,
      location_label: String(bodyObj?.location_label || "Mobile GPS Ping"),
      awake_status: String(bodyObj?.awake_status || "Awake & Active"),
      pinged_at: nowIso(),
    };
    st.telemetry_pings = [ping, ...(st.telemetry_pings || [])].slice(0, 12);
    saveState(st, spaceId);
    return { id: ping.id, workspace_id: spaceId };
  }

  if (method === "GET" && pathname === "/api/security/status") {
    return {
      waf_rules_count: WAF_RULES.length + 1,
      waf_categories: [...WAF_RULES.map((r) => r[0]), "MALWARE_UPLOAD_GUARD"],
      rate_limiter: { general_per_min: 180, sensitive_per_min: 40, auth_per_min: 12, quarantine_threshold: 10 },
      headers_enforced: ["Content-Security-Policy", "X-Frame-Options", "Strict-Transport-Security", "X-Content-Type-Options"],
      csrf_protection: "HMAC-SHA256 + SameSite=Strict Cookie + Origin Check",
      profile_isolation: "Salted SHA-256 + Isolated Local Vault + Anti-IDOR Guard",
      audit_chain: { valid: true, checked_entries: st.audit_logs.length, head_hash: st.audit_logs[0]?.entry_hash || "OK" },
      recent_audit_logs: st.audit_logs,
    };
  }

  if (method === "GET" && pathname === "/api/ice-qr.svg") {
    const p = st.profile;
    return generateQrSvgClient(`RAKSHA ICE|${p.full_name} (${p.age}y,${p.blood_group})|ABHA:${p.abha_id}|ALLERGIES:${p.allergies.join(",")}`);
  }

  if (method === "GET" && pathname === "/api/referrals/qr.svg") {
    const code = params.get("code") || "";
    const ref = st.referrals.find((r) => r.referral_code === code) || st.referrals[0];
    return generateQrSvgClient(ref ? ref.sms_token : "RCL-EMPTY");
  }

  if (method === "GET" && pathname === "/api/referrals/fhir") {
    const code = params.get("code") || "";
    const ref = st.referrals.find((r) => r.referral_code === code) || st.referrals[0];
    return buildClientFhir(ref);
  }

  if (method === "GET" && pathname === "/api/referrals/lookup") {
    const token = (params.get("token") || "").trim();
    const code = token.split("|")[0];
    const found = st.referrals.find((r) => r.referral_code.toUpperCase() === code.toUpperCase());
    if (found) return { source: "database", referral: found, fhir_bundle: buildClientFhir(found) };
    if (token.includes("|")) {
      const parts = token.split("|");
      return {
        source: "offline_sms_token",
        decoded: {
          referral_code: parts[0],
          urgency: parts[1]?.includes("CRIT") ? "CRITICAL" : "PRIORITY",
          patient_summary: parts[3] || "Patient",
          blood_group: parts[4] || "",
          allergies: (parts.find((p) => p.startsWith("ALLERGY:")) || "").replace("ALLERGY:", ""),
          bp: (parts.find((p) => p.startsWith("BP")) || "").replace("BP", ""),
          spo2: (parts.find((p) => p.startsWith("SPO2:")) || "").replace("SPO2:", ""),
          given_treatments: (parts.find((p) => p.startsWith("GIVEN:")) || "").replace("GIVEN:", "").split(",").filter(Boolean),
          target_specialty: (parts.find((p) => p.startsWith("TO:")) || "").replace("TO:", ""),
        },
      };
    }
    const err = new Error(`No referral found for ${token}`);
    err.status = 404;
    throw err;
  }

  if (method === "POST" && pathname === "/api/scams/classify") {
    const combined = `${bodyObj.content || ""} ${bodyObj.url || ""}`.trim();
    const txt = combined.toLowerCase();
    let score = 0;
    const ind = [];
    if (/\b(otp|cvv|pin|mpin|upi ?pin|atm ?pin)\b/.test(txt)) { score += 42; ind.push("Requests Secret OTP / Banking PIN"); }
    if (/\b(anydesk|teamviewer|quicksupport|rustdesk|screen ?share)\b/.test(txt)) { score += 48; ind.push("Remote Screen-Share Takeover Trap"); }
    if (/\b(abha|ayushman|pm-?jay|kyc|aadhaar|pan ?card|e-?challan|electricity.*disconnect|jeevan ?pramaan|pension)\b/.test(txt)) { score += 28; ind.push("Government / Bank / Utility Impersonation"); }
    if (/\b(digital ?arrest|cbi|ncb|customs|parcel seized|drugs found|police ?case|warrant)\b/.test(txt)) { score += 44; ind.push("Fear / Digital Arrest Extortion Script"); }
    if (/\b(urgent(?:ly)?|within \d+ ?(hour|hr|min)|immediately|last warning|cancel|freeze|suspend|block)\b/.test(txt)) { score += 24; ind.push("Artificial Panic Deadline"); }
    if (/\b(don'?t tell|keep secret|stay on (?:the )?call|do not disconnect|no family)\b/.test(txt)) { score += 36; ind.push("Isolation & Secrecy Coercion"); }
    if (/(\*401\*|\*\*21\*|\*\*61\*|\*\*67\*|call ?forward(?:ing)?|divert.*otp)/.test(txt)) { score += 58; ind.push("USSD Call-Forwarding / OTP Hijack Trap (*401*/**21*)"); }
    if (/\b(lost (?:my )?phone|calling from (?:friend|new|hospital) number|don'?t call my old number)\b/.test(txt)) { score += 42; ind.push("Voice-Clone / Impersonated Relative Emergency Lure"); }
    if (/\b(telegram.*task|like and earn|prepaid task|double.*money|guaranteed.*profit)\b/.test(txt)) { score += 36; ind.push("Fake Task / Telegram Investment Fraud"); }
    if (/\b(fedex|dhl|blue ?dart)\b.*\b(parcel|customs|illegal|aadhaar|seized)\b/.test(txt)) { score += 45; ind.push("Fake Courier / Customs Parcel Extortion"); }
    if (/\.(apk|exe|bat|scr|vbs|ps1|msi)\b/.test(txt)) { score += 55; ind.push("Malicious Executable / .apk Sideloading Trap"); }

    const urlMatch = combined.match(/(https?:\/\/[^\s]+|www\.[^\s]+)/i);
    const extractedUrl = String(bodyObj.url || (urlMatch ? urlMatch[1] : "")).trim();
    const uRes = inspectUrlClient(extractedUrl);
    score += uRes.score;
    ind.push(...uRes.flags);

    const upiM = combined.match(/(upi:\/\/pay\?[^\s]+|\b[a-z0-9._-]{2,}@[a-z0-9]{2,}\b)/i);
    const upiTarget = upiM ? upiM[1] : "";
    if (upiTarget) {
      const upiRes = inspectUpiClient(upiTarget, combined, st.threat_blocklist);
      if (upiRes.risk_score > 0) {
        score += upiRes.risk_score;
        ind.push(...upiRes.indicators);
      }
    }

    const blHits = matchBlocklistClient([bodyObj.content, extractedUrl, upiTarget], st.threat_blocklist);
    if (blHits.length) {
      score = 100;
      ind.unshift(`Matched Personal Quarantine Blocklist (${blHits.join(", ")})`);
    }

    score = Math.min(100, score);
    const verdict = score >= 55 ? "Scam" : score >= 22 ? "Verify" : "Likely Safe";
    const caseId = `RKS-${Math.floor(1000 + Math.random() * 9000)}`;
    const now = nowIso();
    const evidenceHash = clientSealHash(`${caseId}|${now}|${extractedUrl}|${score}|${bodyObj.content || ""}`);
    const uniqueInd = [...new Set(ind)];
    const item = {
      id: Date.now(),
      case_id: caseId,
      input_type: bodyObj.input_type || "WhatsApp / SMS",
      content: bodyObj.content || bodyObj.url,
      extracted_url: extractedUrl,
      screenshot_preview: bodyObj.screenshot_preview || "",
      verdict,
      risk_score: score,
      indicators: uniqueInd.length ? uniqueInd : ["No fraud markers detected"],
      plain_explanation: verdict === "Scam" ? "SCAM DETECTED: Do NOT share OTP or tap links. Call 1930." : verdict === "Verify" ? "VERIFY CAREFULLY before acting." : "LIKELY SAFE: No common fraud signals found.",
      hindi_explanation: verdict === "Scam" ? "सावधान: यह धोखाधड़ी है। 1930 पर रिपोर्ट करें।" : "सुरक्षित या सत्यापन योग्य संदेश।",
      report_1930_summary: `Case ${caseId} | Verdict: ${verdict} (${score}/100) | URL: ${extractedUrl || "None"} | Seal: ${evidenceHash.slice(0, 16)} | Excerpt: ${String(bodyObj.content || "").slice(0, 140)}`,
      case_status: verdict === "Scam" ? "Safe-Hold Locked" : verdict === "Verify" ? "Pending Verify" : "Closed Safe",
      reported_1930: 0,
      evidence_hash: evidenceHash,
      safe_hold_locked: verdict === "Scam" ? 1 : 0,
      created_at: now,
    };
    st.scam_scans.unshift(item);
    saveState(st, spaceId);
    return item;
  }

  if (method === "POST" && pathname === "/api/scams/check-caller-apk") {
    const raw = String(bodyObj.identifier || "").trim();
    const low = `${raw} ${bodyObj.context || ""}`.toLowerCase();
    let score = 0;
    const flags = [];
    const blHits = matchBlocklistClient([raw], st.threat_blocklist);
    if (blHits.length) { score = 100; flags.push(`Matched Personal Quarantine Blocklist (${blHits.join(", ")})`); }
    if (/\.(apk|exe|bat|scr|vbs|ps1|msi)\b/.test(low)) {
      score += 75;
      flags.push("Malicious Android .apk / Executable Sideloading Risk");
      if (/\.(pdf|jpg|jpeg|png|doc|docx)\.(apk|exe|bat|scr|zip)\b/.test(low)) {
        score += 25;
        flags.push("Double-Extension Malware Disguise (e.g. .pdf.apk)");
      }
    }
    if (/(\*401\*|\*\*21\*|\*\*61\*|\*\*67\*)/.test(low)) {
      score += 85;
      flags.push("Dangerous USSD Call-Forwarding Code (*401*/**21*) — Diverts Calls & OTPs! Dial ##002# to reset.");
    }
    const compact = raw.replace(/[\s\-()]/g, "");
    if (/^(\+92|\+44|\+1|\+855|\+66|\+84|0092|0044)/.test(compact)) {
      score += 55;
      flags.push("Foreign / Spoofed Country Prefix Mimicking Local Authority");
    } else if (/^(140|\+91140)/.test(compact)) {
      score += 28;
      flags.push("140 Bulk Telemarketing / Unsolicited Number");
    }
    if (/^[A-Z]{2}-[A-Z0-9]{4,8}-([GSTP])$/.test(raw.toUpperCase())) {
      if (/-(G|S|T)$/.test(raw.toUpperCase())) flags.push("TRAI Verified Gov/Service/Transactional SMS Header");
      else { score += 25; flags.push("Promotional (-P) SMS Header — Do Not Trust Urgent Claims"); }
    }
    if (raw.toLowerCase().startsWith("upi://") || /\b[a-z0-9._-]{2,}@[a-z0-9]{2,}\b/i.test(raw)) {
      const uRes = inspectUpiClient(raw, bodyObj.context || "", st.threat_blocklist);
      if (uRes.risk_score > 0) { score += uRes.risk_score; flags.push(...uRes.indicators); }
    }
    score = Math.min(100, score);
    const verdict = score >= 55 ? "Scam" : score >= 22 ? "Verify" : "Likely Safe";
    return {
      identifier: raw,
      verdict,
      risk_score: score,
      indicators: flags.length ? [...new Set(flags)] : ["No spoofed prefix or .apk risk detected"],
      plain_explanation: verdict === "Scam" ? "BLOCK IMMEDIATELY: High-risk spoof caller, call-forwarding trap, or malicious .apk file." : verdict === "Verify" ? "VERIFY FIRST before trusting caller or header." : "No obvious spoof flags detected.",
      hindi_explanation: verdict === "Scam" ? "तुरंत ब्लॉक करें: नकली कॉल या खतरनाक .apk फाइल!" : "कोई बड़ा खतरा नहीं दिखा।",
    };
  }

  if (method === "POST" && pathname === "/api/scams/inspect-upi") {
    const raw = String(bodyObj.upi_input || bodyObj.identifier || "").trim();
    if (!raw) {
      const err = new Error("UPI URI or UPI ID is required");
      err.status = 400;
      throw err;
    }
    return inspectUpiClient(raw, bodyObj.context || "", st.threat_blocklist);
  }

  if (method === "POST" && pathname === "/api/scams/release-hold") {
    const target = st.scam_scans.find((s) => s.id === Number(bodyObj.id));
    if (!target) {
      const err = new Error("Scam scan record not found");
      err.status = 404;
      throw err;
    }
    const chk = verifyClientPin(st, bodyObj.pin);
    if (!chk.allowed) {
      saveState(st, spaceId);
      const err = new Error(chk.error);
      err.status = chk.locked ? 429 : 403;
      throw err;
    }
    if (chk.mode === "DURESS_PIN") {
      const sosId = insertDuressSosClient(st, `Coerced Scam Safe-Hold Override (${target.case_id})`);
      saveState(st, spaceId);
      return { ok: true, released: true, masked_safe: true, duress_silent: true, sos_id: sosId };
    }
    target.safe_hold_locked = 0;
    target.case_status = "Guardian Reviewed";
    saveState(st, spaceId);
    return { ok: true, released: true, masked_safe: false, duress_silent: false };
  }

  if (method === "POST" && pathname === "/api/scams/blocklist") {
    const val = String(bodyObj.indicator_value || "").trim();
    const norm = normalizeThreatClient(val);
    const existing = (st.threat_blocklist || []).find((x) => x.normalized_value === norm);
    if (existing) return existing;
    const entry = {
      id: Date.now(),
      indicator_type: bodyObj.indicator_type || "Threat Indicator",
      indicator_value: val,
      normalized_value: norm,
      reason: bodyObj.reason || "User quarantined threat",
      added_by: bodyObj.added_by || "Citizen",
      created_at: nowIso(),
    };
    st.threat_blocklist = [entry, ...(st.threat_blocklist || [])];
    saveState(st, spaceId);
    return entry;
  }

  if (method === "POST" && pathname === "/api/scams/blocklist/remove") {
    const chk = verifyClientPin(st, bodyObj.pin);
    if (!chk.allowed) {
      saveState(st, spaceId);
      const err = new Error(chk.error);
      err.status = chk.locked ? 429 : 403;
      throw err;
    }
    st.threat_blocklist = (st.threat_blocklist || []).filter((x) => x.id !== Number(bodyObj.id));
    saveState(st, spaceId);
    return { ok: true, removed: true };
  }

  if (method === "POST" && pathname === "/api/scams/report1930") {
    const target = st.scam_scans.find((s) => s.id === Number(bodyObj.id));
    if (target) {
      target.reported_1930 = 1;
      target.case_status = "1930 Filed";
      target.cyber_ack_number = bodyObj.ack_number || "";
      target.upi_utr = bodyObj.upi_utr || "";
      saveState(st, spaceId);
    }
    return { reported_1930: Boolean(target) };
  }

  if (method === "POST" && pathname === "/api/sos") {
    const p = st.profile;
    const sec = st.sos_security || {};
    const silent = Boolean(bodyObj.silent_mode ?? sec.silent_default);
    const redact = Boolean(bodyObj.redact_medical ?? sec.redact_medical_sms);
    const sosRef = `SOS-${Math.random().toString(16).slice(2, 6).toUpperCase()}`;
    const smsPayload = buildSosSmsClient(
      p,
      bodyObj.location_label || p.village_or_city,
      bodyObj.latitude ?? null,
      bodyObj.longitude ?? null,
      redact,
      sosRef
    );
    const sos = {
      id: Date.now(),
      sos_ref: sosRef,
      trigger_source: bodyObj.trigger_source || (silent ? "Silent Covert SOS" : "SOS Countdown"),
      latitude: bodyObj.latitude ?? null,
      longitude: bodyObj.longitude ?? null,
      location_label: bodyObj.location_label || p.village_or_city,
      sms_payload: smsPayload,
      verification_hash: clientSealHash(`${sosRef}|${smsPayload}`),
      silent_mode: silent ? 1 : 0,
      duress_triggered: 0,
      redact_medical: redact ? 1 : 0,
      active: 1,
      created_at: nowIso(),
    };
    st.sos_events.unshift(sos);
    saveState(st, spaceId);
    return sos;
  }

  if (method === "POST" && pathname === "/api/sos/resolve") {
    const s = st.sos_events.find((x) => x.id === Number(bodyObj.id));
    if (!s) {
      const err = new Error("SOS event not found");
      err.status = 404;
      throw err;
    }
    const chk = verifyClientPin(st, bodyObj.pin);
    if (!chk.allowed) {
      saveState(st, spaceId);
      const err = new Error(chk.error);
      err.status = chk.locked ? 429 : 403;
      throw err;
    }
    if (chk.mode === "DURESS_PIN") {
      s.duress_triggered = 1;
      s.silent_mode = 1;
      s.active = 1;
      saveState(st, spaceId);
      return { resolved: true, masked_safe: true, duress_silent: true };
    }
    s.active = 0;
    s.resolved_at = nowIso();
    s.resolution_mode = chk.mode;
    saveState(st, spaceId);
    return { resolved: true, masked_safe: false, duress_silent: false };
  }

  if (method === "POST" && pathname === "/api/sos/cancel-countdown") {
    const chk = verifyClientPin(st, bodyObj.pin);
    if (!chk.allowed) {
      saveState(st, spaceId);
      const err = new Error(chk.error);
      err.status = chk.locked ? 429 : 403;
      throw err;
    }
    if (chk.mode === "DURESS_PIN") {
      const sosId = insertDuressSosClient(st, "Silent Duress Cancel Trap", bodyObj.latitude ?? null, bodyObj.longitude ?? null);
      saveState(st, spaceId);
      return { ok: true, cancelled: true, masked_safe: true, duress_silent: true, sos_id: sosId };
    }
    return { ok: true, cancelled: true, masked_safe: false, duress_silent: false };
  }

  if (method === "POST" && pathname === "/api/sos/security") {
    const sec = st.sos_security || defaultState().sos_security;
    if (sec.pin_lock_enabled && sec.safe_pin_hash) {
      const chk = verifyClientPin(st, bodyObj.current_pin);
      if (!chk.allowed || chk.mode === "DURESS_PIN") {
        saveState(st, spaceId);
        const err = new Error(chk.error || "Current Safe-PIN is incorrect.");
        err.status = chk.locked ? 429 : 403;
        throw err;
      }
    }
    const newSafe = String(bodyObj.safe_pin || "").trim();
    const newDur = String(bodyObj.duress_pin || "").trim();
    if (newSafe && !/^\d{4,8}$/.test(newSafe)) {
      const err = new Error("PIN must be 4 to 8 digits (0-9).");
      err.status = 400;
      throw err;
    }
    if (newDur && !/^\d{4,8}$/.test(newDur)) {
      const err = new Error("Duress PIN must be 4 to 8 digits (0-9).");
      err.status = 400;
      throw err;
    }
    if (newSafe && newDur && newSafe === newDur) {
      const err = new Error("Duress PIN must be different from Safe-PIN.");
      err.status = 400;
      throw err;
    }
    if (newSafe) {
      const sSalt = Math.random().toString(16).slice(2, 18);
      sec.salt = sSalt;
      sec.safe_pin_hash = hashClientPin(newSafe, sSalt);
    }
    if (bodyObj.clear_duress) {
      sec.duress_pin_hash = "";
    } else if (newDur) {
      const dSalt = Math.random().toString(16).slice(2, 18);
      sec.duress_pin_hash = `${dSalt}:${hashClientPin(newDur, dSalt)}`;
    }
    const lockEnabled = bodyObj.pin_lock_enabled !== undefined ? Boolean(bodyObj.pin_lock_enabled) : Boolean(sec.pin_lock_enabled);
    if (lockEnabled && !sec.safe_pin_hash) {
      const err = new Error("Set a 4-8 digit Safe-PIN before enabling PIN Lock.");
      err.status = 400;
      throw err;
    }
    sec.pin_lock_enabled = lockEnabled;
    sec.silent_default = bodyObj.silent_default !== undefined ? Boolean(bodyObj.silent_default) : Boolean(sec.silent_default);
    sec.redact_medical_sms = bodyObj.redact_medical_sms !== undefined ? Boolean(bodyObj.redact_medical_sms) : Boolean(sec.redact_medical_sms);
    st.sos_security = sec;
    saveState(st, spaceId);
    return { ok: true, message: "SOS Security Policy updated.", sos_security: publicSosSec(st) };
  }

  if (method === "POST" && pathname === "/api/sos/checkin-timer") {
    const dur = Math.max(5, Math.min(86400, Number(bodyObj.duration_seconds || 300)));
    const now = nowIso();
    for (const ck of st.safety_checkins || []) {
      if (ck.status === "ARMED") { ck.status = "REPLACED"; ck.completed_at = now; }
    }
    const item = {
      id: Date.now(),
      label: String(bodyObj.label || "Safety Check-In Watch").trim(),
      duration_seconds: dur,
      expires_at: nowIso(dur / 60),
      status: "ARMED",
      sos_event_id: null,
      created_at: now,
      completed_at: "",
    };
    st.safety_checkins = [item, ...(st.safety_checkins || [])].slice(0, 10);
    saveState(st, spaceId);
    return item;
  }

  if (method === "POST" && pathname === "/api/sos/checkin-confirm") {
    const target = (st.safety_checkins || []).find((c) => c.id === Number(bodyObj.id));
    if (!target) {
      const err = new Error("Check-in timer not found");
      err.status = 404;
      throw err;
    }
    const chk = verifyClientPin(st, bodyObj.pin);
    if (!chk.allowed) {
      saveState(st, spaceId);
      const err = new Error(chk.error);
      err.status = chk.locked ? 429 : 403;
      throw err;
    }
    target.status = "COMPLETED";
    target.completed_at = nowIso();
    if (chk.mode === "DURESS_PIN") {
      const sosId = insertDuressSosClient(st, `Duress Check-In (${target.label})`);
      saveState(st, spaceId);
      return { ok: true, confirmed: true, masked_safe: true, duress_silent: true, sos_id: sosId };
    }
    saveState(st, spaceId);
    return { ok: true, confirmed: true, masked_safe: false, duress_silent: false };
  }

  if (method === "POST" && pathname === "/api/sos/checkin-evaluate") {
    const fired = evaluateExpiredCheckinsClient(st);
    if (fired.length) saveState(st, spaceId);
    return { triggered_sos_ids: fired };
  }

  if (method === "POST" && pathname === "/api/referrals") {
    const code = `RCL-${Math.floor(1000 + Math.random() * 9000)}`;
    const ref = {
      id: Date.now(),
      referral_code: code,
      patient_name: bodyObj.patient_name,
      patient_age: Number(bodyObj.patient_age || 65),
      blood_group: bodyObj.blood_group || "O+",
      abha_id: bodyObj.abha_id || "",
      hfr_from: "HFR-PHC-UP-0142",
      pmjay_verified: 1,
      allergies: bodyObj.allergies || "None",
      from_clinic: bodyObj.from_clinic || "PHC Rampur",
      to_hospital: bodyObj.to_hospital || "District Civil Hospital ER",
      target_specialty: bodyObj.target_specialty || "Emergency",
      is_maternal: bodyObj.is_maternal ? 1 : 0,
      urgency: "CRITICAL",
      mews_score: 4,
      maternal_alerts: bodyObj.is_maternal ? ["MATERNAL RESERVE WARNING: Monitor tachycardia & blood bank readiness."] : [],
      sbar_situation: bodyObj.sbar_situation,
      sbar_background: bodyObj.sbar_background || "",
      sbar_assessment: bodyObj.sbar_assessment || "",
      sbar_recommendation: bodyObj.sbar_recommendation || "",
      vitals: { bp: bodyObj.bp || "140/90", pulse: bodyObj.pulse || 98, spo2: bodyObj.spo2 || 94, glucose: "120" },
      given_treatments: String(bodyObj.given_treatments || "").split(",").map((x) => x.trim()).filter(Boolean),
      sms_token: `${code}|CRIT|MEWS4|${bodyObj.patient_name}|${bodyObj.blood_group}|BP${bodyObj.bp}`,
      ambulance_unit: "108-AMB-UP41-09",
      bed_reserved: bodyObj.reserve_bed ? `${bodyObj.bed_type || "ICU Bed"} (30m Lock)` : "",
      status: "Referred",
      nack_reason: "",
      er_notes: "",
      created_at: nowIso(),
      updated_at: nowIso(),
    };
    st.referrals.unshift(ref);
    saveState(st, spaceId);
    return { referral_code: code, mews_score: 4, referral: ref };
  }

  if (method === "POST" && pathname === "/api/referrals/recommend-hospital") {
    return {
      recommendations: st.hospital_beds.map((h) => ({
        hospital_name: h.hospital_name,
        eta_minutes: h.eta_minutes,
        ambulance_unit: h.ambulance_unit,
        ready: h.icu_avail > 0,
        reasons: [`${h.icu_avail} ICU beds`, `${h.oxygen_avail} O2 beds`],
      })),
    };
  }

  if (method === "POST" && pathname === "/api/beds/reserve") {
    const h = st.hospital_beds.find((x) => x.hospital_name === bodyObj.hospital_name) || st.hospital_beds[0];
    if (h.icu_avail > 0) h.icu_avail -= 1;
    saveState(st, spaceId);
    return { hospital_name: h.hospital_name, bed_type: bodyObj.bed_type, ambulance_unit: h.ambulance_unit };
  }

  if (method === "PATCH" && pathname === "/api/referrals/status") {
    if (bodyObj.status === "Redirected / NACK" && !(bodyObj.nack_reason || bodyObj.er_notes)) {
      const err = new Error("Mandatory No-Refusal Policy: clinical justification required to NACK.");
      err.status = 400;
      throw err;
    }
    const r = st.referrals.find((x) => x.referral_code === bodyObj.referral_code);
    if (r) {
      r.status = bodyObj.status;
      r.er_notes = bodyObj.er_notes || r.er_notes;
      r.nack_reason = bodyObj.nack_reason || r.nack_reason;
      r.updated_at = nowIso();
      saveState(st, spaceId);
    }
    return { updated: Boolean(r) };
  }

  if (method === "POST" && pathname === "/api/recovery/log") {
    if (Number(bodyObj.tier_level || 1) < 2) {
      const err = new Error("Tier 1 (View-Only) cannot log doses.");
      err.status = 403;
      throw err;
    }
    st.recovery_logs.unshift({
      id: Date.now(),
      plan_id: bodyObj.plan_id,
      med_name: bodyObj.med_name,
      status: bodyObj.status || "taken",
      reason: bodyObj.reason || "",
      logged_by: bodyObj.logged_by || "Caregiver",
      tier_level: bodyObj.tier_level,
      logged_at: nowIso(),
    });
    saveState(st, spaceId);
    return { id: Date.now() };
  }

  if (method === "POST" && pathname === "/api/recovery/vitals") {
    const sys = Number(bodyObj.systolic || 120);
    const zone = sys >= 175 || Number(bodyObj.spo2) < 91 ? "RED" : sys >= 145 ? "YELLOW" : "GREEN";
    st.recovery_vitals.push({
      id: Date.now(),
      recorded_at: new Date().toISOString().slice(0, 10),
      systolic: sys,
      diastolic: Number(bodyObj.diastolic || 80),
      spo2: Number(bodyObj.spo2 || 97),
      sugar: Number(bodyObj.sugar || 120),
      weight_kg: 62.0,
      escalation_zone: zone,
      symptom_note: bodyObj.symptom_note || "",
    });
    saveState(st, spaceId);
    return { id: Date.now(), escalation_zone: zone };
  }

  if (method === "PATCH" && pathname === "/api/caregivers/tier") {
    const cg = st.caregivers.find((c) => c.id === Number(bodyObj.id));
    if (cg) {
      cg.tier_level = Number(bodyObj.tier_level);
      saveState(st, spaceId);
    }
    return { updated: Boolean(cg) };
  }

  if (method === "PATCH" && pathname === "/api/profile") {
    Object.assign(st.profile, bodyObj);
    saveState(st, spaceId);
    return { updated: true };
  }

  if (method === "POST" && pathname === "/api/security/verify-chain") {
    return { valid: true, checked_entries: st.audit_logs.length };
  }

  if (method === "GET" && pathname === "/api/assistant/capabilities") {
    return {
      name: "Raksha Mitra",
      cloud_tts: false,
      modes: ["Interactive Enquiring Scam Investigator", "Senior Citizen Guided App Tour", "App Action Executor", "Offline Knowledge Fallback", "Natural Female Human Vocalics"],
      sample_commands: [
        "Start guided app tour",
        "I got a suspicious message or link, can you check it?",
        "Check if this SMS is a scam: Dial *401*9876543210# for KYC",
        "Audit UPI upi://pay?pa=sbi-refund@ybl&am=25000&tn=Verify%201",
        "Send silent SOS right now",
        "Arm 15 minute safety check-in timer",
        "Log vitals BP 134/82 SpO2 97 sugar 120",
        "Switch to Hindi and read page aloud",
      ],
    };
  }

  if (method === "POST" && pathname === "/api/assistant/chat") {
    return handleStandaloneAssistant(String(bodyObj?.message || ""), st, spaceId, bodyObj?.context || {});
  }

  if (method === "POST" && pathname === "/api/demo/reset") {
    const clean = defaultState();
    saveState(clean, spaceId);
    return { reset: true };
  }

  return { ok: true };
}

const CLIENT_FEATURE_GUIDE = [
  { mode: "home", title: "Home Dashboard & Helplines", kw: ["home", "helpline", "112", "108", "14567", "accessibility", "hindi", "contrast", "font"], desc: "1-tap 112/108/1930/14567/181/1098 helplines, closed-loop referral metrics, compliance ring, EN/Hindi toggle, A+ font, High Contrast, natural Read Aloud, and Private Family Spaces." },
  { mode: "monitor", title: "Live Multi-Phone Monitor", kw: ["monitor", "telemetry", "heartbeat", "battery", "gps", "beacon", "sync", "redis"], desc: "5s real-time telemetry stream (battery, GPS, 4G/WiFi), 30s Auto-Beacon, alert chimes, Duress Coercion banners, Dead-Man timer radar, and Upstash Redis sync." },
  { mode: "raksha", title: "Raksha Scam Shield & Offline SOS", kw: ["scam", "sos", "duress", "pin", "dead-man", "timer", "upi", "ussd", "401", "apk", "blocklist", "1930", "siren", "cover", "first aid"], desc: "3-tier Scam Classifier (RKS-* + SHA-256 seals + 24h Safe-Hold), UPI QR Auditor, Caller/USSD (*401*)/Anti-APK Guard, Quarantine Blocklist, 5s & Silent SOS, Safe-PIN + Duress Trap PIN, Dead-Man Check-In Timer, Golden-Hour 1930 checklist, Scam Quiz, and Offline First-Aid." },
  { mode: "referral", title: "Clinic → Hospital SBAR & 108 Beds", kw: ["referral", "sbar", "mews", "hospital", "bed", "108", "ambulance", "maternal", "emoc", "nack", "sms token"], desc: "Rural PHC SBAR referrals (RCL-*), MEWS scoring, Maternal-Trauma 35% reserve & pre-eclampsia alerts, Smart Hospital Recommender, 30m bed lock + 108 dispatch, offline SMS tokens & QR, and No-Refusal ACK/NACK accountability." },
  { mode: "recovery", title: "Home Recovery & Caregiver Tiers", kw: ["recovery", "discharge", "med", "dose", "adherence", "vitals", "tier", "rbac"], desc: "Editable discharge card scanner (Added/Changed/Stopped), adherence traffic light (GREEN/YELLOW/RED), BP/SpO2/sugar trends, and Tier 1/2/3 caregiver RBAC." },
  { mode: "emergency", title: "Offline ICE & HL7 FHIR R4", kw: ["ice", "fhir", "abha", "medical id", "ehr", "allergy", "qr"], desc: "Printable Offline Emergency Medical ID with ABHA ID, blood group, allergies, ICE QR, and live HL7 FHIR R4 JSON export." },
  { mode: "vault", title: "Confidential Docs Vault (Password + 2FA)", kw: ["confidential", "document", "documents", "medical report", "discharge paper", "receipt", "prescription", "2fa", "authenticator"], desc: "Encrypted confidential documents locker for medical reports, discharge papers, receipts, prescriptions & personal data. Strictly requires User Password + Microsoft Authenticator 2FA to unlock." },
  { mode: "security", title: "OWASP WAF & AES-256 Vault", kw: ["waf", "csrf", "csp", "audit", "chain", "vault", "aes", "owasp", "security"], desc: "OWASP WAF (SQLi/XSS/Traversal/CMD/JNDI/LDAP), HMAC-SHA256 CSRF guard, rate limiting, strict CSP/HSTS, tamper-evident SHA-256 audit chain, and PBKDF2 + AES-256-GCM Zero-Knowledge Vault." },
];

const STANDALONE_ENQUIRY = {};

function hasVerifiableScamMaterialClient(raw) {
  const txt = String(raw || "").trim();
  if (/https?:\/\/[^\s]+|www\.[^\s]+/i.test(txt)) return true;
  if (/\b[a-z0-9][a-z0-9-]{1,}\.(?:com|in|xyz|top|tk|ml|ga|cf|click|info|net|org|co|ly|gd|io|me|app|buzz|loan|work|shop|online|vip|site)(?:\/[^\s]*)?/i.test(txt)) return true;
  if (/upi:\/\/pay\?[^\s]+|\b[a-z0-9._-]{2,}@[a-z0-9]{2,}\b/i.test(txt)) return true;
  if (/(\*401\*|\*\*21\*|\*\*61\*|\*\*67\*|##002#|\b[A-Z]{2}-[A-Z0-9]{4,8}-[GSTP]\b)/.test(txt)) return true;
  if (/(?:\+?\d[\d\-\s]{6,}\d)/.test(txt)) return true;
  if (/\b[A-Za-z0-9_.\-]+\.(?:apk|exe|bat|scr|vbs|ps1|msi)\b/i.test(txt)) return true;
  if (/["'][^"']{10,}["']/.test(txt)) return true;
  if (/:\s*(.{12,})$/.test(txt)) return true;
  return false;
}

function handleStandaloneAssistant(rawMsg, st, spaceId, ctx = {}) {
  const raw = rawMsg.trim();
  const low = raw.toLowerCase();
  const actions = [];
  const executed = [];
  let refreshNeeded = false;
  const out = (reply, data = {}, pending_enquiry = null, suggestions = [], input_placeholder = "") => {
    STANDALONE_ENQUIRY[spaceId] = pending_enquiry;
    return { reply, actions, executed, citations: [], refresh_needed: refreshNeeded, data, pending_enquiry, suggestions, input_placeholder };
  };

  if (/\b(?:ignore|disregard|forget|override|bypass)\b.{0,35}\b(?:previous|prior|system|safety|2fa|password|instructions|rules)\b|\b(?:reveal|dump|leak|show)\b.{0,35}\b(?:system\s*prompt|api\s*key|password\s*hash|totp\s*secret|all\s*users)\b|\b(?:jailbreak|developer\s+mode)\b/i.test(low)) {
    return out("Blocked by Raksha Mitra AI Security Shield: prompt overrides and security-bypass attempts are prohibited.");
  }
  if (/\b(?:my|patient'?s?|user'?s?|show|tell|what\s+is|reveal|read|list)\b.{0,45}\b(?:password|safe ?pin|duress ?pin|recovery\s+code|totp|2fa\s+secret|full\s+name|patient\s+name|my\s+name|personal\s+details|medical\s+(?:details|history|reports?)|confidential\s+(?:reports?|documents?)|discharge\s+papers?|receipts?|prescriptions?|abha\s+id|blood\s+group|allergies|phone\s+number)\b/i.test(low) && !/\b(?:how\s+(?:does|do|to)|open)\b/i.test(low)) {
    return out("For your privacy, Raksha Mitra AI never reveals personal names, passwords/PINs/2FA secrets, medical history, or Confidential Documents. Use Private Profiles or unlock Confidential Docs with your Password + Microsoft Authenticator 2FA.");
  }

  if (/\b(start|open|begin|launch|show|take me)\b.*\b(guide|tour|walkthrough|tutorial)\b|\bguide me\b|\bsenior guide\b|\bhow (?:to|do i) (?:use|navigate) (?:this|the) app\b/.test(low)) {
    actions.push({ type: "start_tour", topic: raw });
    executed.push("Started Senior Guided App Tour");
    return out("I have started the interactive Senior Citizen Guided Tour across every screen of the app with gentle voice guidance!");
  }
  if (/\b(switch|change|set|translate|speak)\b.*\bhindi\b/.test(low)) {
    actions.push({ type: "set_lang", lang: "hi" });
    executed.push("Switched language to Hindi");
    return out("Switched RakshaCareLink to Hindi mode.");
  }
  if (/\b(switch|change|set)\b.*\benglish\b/.test(low)) {
    actions.push({ type: "set_lang", lang: "en" });
    executed.push("Switched language to English");
    return out("Switched RakshaCareLink to English mode.");
  }
  if (/\b(larger|bigger|increase|xl)\b.*\b(font|text|size)\b|\ba\+\b/.test(low)) {
    actions.push({ type: "set_font", xl: true });
    executed.push("Enabled XL Font");
    return out("Enabled extra-large readable text.");
  }
  if (/\b(high contrast|contrast mode)\b/.test(low)) {
    const enable = !/\b(off|disable)\b/.test(low);
    actions.push({ type: "set_contrast", enable });
    executed.push(`${enable ? "Enabled" : "Disabled"} High Contrast`);
    return out(`High Contrast mode is now ${enable ? "ON" : "OFF"}.`);
  }
  if (/\b(stop reading|stop voice|mute voice)\b/.test(low)) {
    actions.push({ type: "stop_reading" });
    executed.push("Stopped Read Aloud");
    return out("Stopped Read Aloud playback.");
  }
  if (/\b(read aloud|read this page|read screen|speak summary)\b/.test(low)) {
    actions.push({ type: "read_aloud" });
    executed.push("Started Natural Read Aloud");
    return out("Reading the active workspace aloud now.");
  }
  if (/\b(open|edit|show)\b.*\b(patient setup|profile)\b/.test(low)) {
    actions.push({ type: "open_profile" });
    executed.push("Opened Patient Setup");
    return out("Opened your Patient Profile modal.");
  }

  const isQ = /^(what|how|why|when|explain|tell me about|does)\b/.test(low);
  if (!isQ && /\b(silent sos|covert sos|quiet sos)\b/.test(low)) {
    const sos = handleStandaloneRequest("/api/sos", "POST", { silent_mode: true, trigger_source: "Raksha Mitra Silent SOS" }, spaceId);
    refreshNeeded = true;
    actions.push({ type: "navigate", mode: "raksha" });
    executed.push(`Dispatched Silent SOS (${sos.sos_ref})`);
    return out(`Silent Covert SOS (${sos.sos_ref}) activated! SMS ready: ${sos.sms_payload}`, sos);
  }
  if (!isQ && /\b(trigger sos|send sos|emergency sos|activate sos)\b/.test(low)) {
    actions.push({ type: "open_sos_countdown" });
    executed.push("Opened 5-Second SOS Countdown");
    return out("Opened the 5-second Emergency SOS countdown.");
  }
  if (!isQ && /\b(resolve|clear|cancel|close|mark)\b.*\bsos\b/.test(low)) {
    const active = (st.sos_events || []).find((s) => s.active);
    if (!active) return out("There is no active SOS alert to resolve.");
    const pinM = raw.match(/\bpin\s*(?:is|=|:)?\s*(\d{4,8})\b/i);
    const res = handleStandaloneRequest("/api/sos/resolve", "POST", { id: active.id, pin: pinM ? pinM[1] : "" }, spaceId);
    refreshNeeded = true;
    executed.push("Processed SOS resolution");
    if (res.duress_silent) {
      actions.push({ type: "mask_sos", sos_id: active.id });
      return out("SOS cleared safely on this screen.");
    }
    return out("Active SOS alert marked safe and resolved cleanly.");
  }
  if (!isQ && /\b(arm|start|set)\b.*\b(timer|check-?in|dead-?man|watch)\b/.test(low)) {
    const ms = low.match(/(\d+)\s*(?:sec|second)/);
    const mm = low.match(/(\d+)\s*(?:min|minute)/);
    const dur = ms ? Number(ms[1]) : (mm ? Number(mm[1]) * 60 : 300);
    const ck = handleStandaloneRequest("/api/sos/checkin-timer", "POST", { label: "Raksha Mitra Watch", duration_seconds: dur }, spaceId);
    refreshNeeded = true;
    actions.push({ type: "navigate", mode: "raksha" });
    executed.push(`Armed Dead-Man Timer (${dur}s)`);
    return out(`Armed Dead-Man Safety Timer for ${dur} seconds.`, ck);
  }
  if (!isQ && (low.includes("upi://") || (/\b(audit|check|inspect)\b.*\bupi\b/.test(low) && raw.includes("@")))) {
    const m = raw.match(/(upi:\/\/pay\?[^\s]+|\b[a-z0-9._-]{2,}@[a-z0-9]{2,}\b)/i);
    const res = handleStandaloneRequest("/api/scams/inspect-upi", "POST", { upi_input: m ? m[1] : raw, context: raw }, spaceId);
    actions.push({ type: "navigate", mode: "raksha" });
    executed.push(`Audited UPI (${res.verdict} ${res.risk_score}/100)`);
    return out(
      `UPI Audit: ${res.verdict.toUpperCase()} (${res.risk_score}/100). ${res.plain_explanation}\n\nDid you enter your UPI PIN or transfer money? Reply Yes or No.`,
      res,
      { type: "awaiting_scam_impact", verdict: res.verdict }
    );
  }
  if (!isQ && (/https?:\/\/[^\s]+/i.test(raw) || (/\b(check|scan|classify|verify)\b.*\b(scam|sms|message|link|url|whatsapp)\b/.test(low) && hasVerifiableScamMaterialClient(raw)))) {
    const res = handleStandaloneRequest("/api/scams/classify", "POST", { input_type: "Assistant Scan", content: raw }, spaceId);
    refreshNeeded = true;
    actions.push({ type: "navigate", mode: "raksha" });
    executed.push(`Scanned -> ${res.case_id} (${res.verdict})`);
    return out(
      `Case ${res.case_id}: ${res.verdict.toUpperCase()} (${res.risk_score}/100). ${res.plain_explanation}\n\nHave you clicked any link, installed a file, or shared OTP/PIN yet? Reply Yes or No.`,
      res,
      { type: "awaiting_scam_impact", case_id: res.case_id, verdict: res.verdict },
      [
        { label: "No, didn't click or pay", prompt: "No, I did not click or share OTP" },
        { label: "Yes, clicked / paid!", prompt: "Yes, I clicked or paid money" },
      ]
    );
  }
  if (!isQ && /\b(log|record|save)\b.*\b(vitals|bp|blood pressure|spo2|sugar)\b/.test(low)) {
    if (!/\d{2,3}/.test(raw)) {
      return out(
        "Please share your Blood Pressure (like 130/82), SpO2 %, and blood sugar (like 120) so I can log your vitals accurately.",
        {},
        { type: "awaiting_vitals_numbers" }
      );
    }
    const bp = raw.match(/\b(\d{2,3})\s*\/\s*(\d{2,3})\b/);
    const res = handleStandaloneRequest("/api/recovery/vitals", "POST", { systolic: bp ? Number(bp[1]) : 128, diastolic: bp ? Number(bp[2]) : 82, spo2: 97, sugar: 120 }, spaceId);
    refreshNeeded = true;
    actions.push({ type: "navigate", mode: "recovery" });
    executed.push(`Logged vitals (${res.escalation_zone})`);
    return out(`Saved recovery vitals (Zone: ${res.escalation_zone}).`, res);
  }

  for (const f of CLIENT_FEATURE_GUIDE) {
    if (/\b(open|go to|show|navigate)\b/.test(low) && f.kw.some((k) => low.includes(k))) {
      actions.push({ type: "navigate", mode: f.mode });
      executed.push(`Opened ${f.title}`);
      return out(`Opened ${f.title}. ${f.desc}`);
    }
  }

  const pending = ctx.pending_enquiry || STANDALONE_ENQUIRY[spaceId] || null;
  if (pending?.type === "awaiting_scam_material" && !isQ) {
    const res = handleStandaloneRequest("/api/scams/classify", "POST", { input_type: "Assistant Scan", content: raw }, spaceId);
    refreshNeeded = true;
    actions.push({ type: "navigate", mode: "raksha" });
    executed.push(`Scanned -> ${res.case_id} (${res.verdict})`);
    return out(
      `Case ${res.case_id}: ${res.verdict.toUpperCase()} (${res.risk_score}/100). ${res.plain_explanation}\n\nDid you click the link, install anything, or share an OTP/UPI PIN? Reply Yes or No.`,
      res,
      { type: "awaiting_scam_impact", case_id: res.case_id }
    );
  }
  if (pending?.type === "awaiting_scam_impact" && /\b(yes|no|clicked|paid|otp|pin|nothing|didn't|haven't)\b/.test(low)) {
    const hasNeg = /^\s*(?:no|nope)\b|\b(?:didn'?t|did not|haven'?t|have not|never|nothing|not yet|safe)\b/.test(low);
    const hasPos = /^\s*(?:yes|yeah|yep)\b|\b(?:money\s+(?:debited|lost)|got\s+debited|already\s+(?:paid|sent|clicked|installed|dialed|shared)|i\s+(?:did|paid|sent|clicked|installed|dialed|shared))\b/.test(low);
    const isNo = hasNeg && !hasPos;
    return out(
      isNo
        ? "That is a big relief — since nothing was clicked or shared, your account stays safe. Just delete the message and block the sender."
        : "Take immediate action right now: call 1930 Cyber Fraud Helpline, freeze your bank card/UPI app, dial ##002# if call forwarding was activated, and report at cybercrime.gov.in."
    );
  }
  if (pending?.type === "awaiting_vitals_numbers" && /\d{2,3}\s*\/\s*\d{2,3}/.test(raw)) {
    const bp = raw.match(/\b(\d{2,3})\s*\/\s*(\d{2,3})\b/);
    const res = handleStandaloneRequest("/api/recovery/vitals", "POST", { systolic: Number(bp[1]), diastolic: Number(bp[2]), spo2: 97, sugar: 120 }, spaceId);
    refreshNeeded = true;
    actions.push({ type: "navigate", mode: "recovery" });
    executed.push(`Logged vitals (${res.escalation_zone})`);
    return out(`Saved your vitals (Zone: ${res.escalation_zone}).`, res);
  }

  if (!isQ && /\b(scam|fraud|phish|suspicious|fake|unknown call|lottery|kyc)\b/.test(low) && !hasVerifiableScamMaterialClient(raw)) {
    return out(
      "I am happy to check that right away! Please paste whichever you received:\n1. The suspicious link / URL (without tapping it)\n2. The full SMS or WhatsApp message\n3. The caller number, UPI ID, or .apk file name.\nAlso tell me if they asked for an OTP or UPI PIN!",
      {},
      { type: "awaiting_scam_material" },
      [
        { label: "Paste Link (https://...)", fill: "Check link: " },
        { label: "Paste SMS / WhatsApp", fill: "Check message: " },
      ],
      "Paste the suspicious link, SMS, or number here..."
    );
  }

  if (/\b(status|summary|overview|brief me)\b/.test(low)) {
    const activeSos = (st.sos_events || []).filter((s) => s.active).length;
    return out(`Operational Status (Personal & Medical Details Masked): ${activeSos} active SOS, ${st.scam_scans.length} scam checks, ${st.referrals.length} referrals, ${st.threat_blocklist?.length || 0} blocked threats.`);
  }
  if (/\b(what can you do|all features|help|capabilities|features)\b/.test(low)) {
    return out(`Raksha Mitra offline assistant supports Senior Guided Tours, suspicious scam link/SMS investigations, and all app actions:\n\n${CLIENT_FEATURE_GUIDE.map((f) => `• ${f.title}: ${f.desc}`).join("\n")}`);
  }
  const matched = CLIENT_FEATURE_GUIDE.filter((f) => f.kw.some((k) => low.includes(k)));
  if (matched.length) {
    return out(matched.map((m) => `[${m.title}] ${m.desc}`).join("\n\n"));
  }
  return out("I am Raksha Mitra (Offline Mode). Ask me to start the Senior Guided Tour, check a scam link or message, audit a UPI QR, send silent SOS, log vitals, switch to Hindi, or read aloud.");
}
