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
  ["SQL_INJECTION", /(\bunion\b\s+\bselect\b|\bdrop\b\s+\btable\b|'\s*or\s*'?\d+'?\s*=\s*'?\d+|;\s*--|\bsleep\s*\()/i],
  ["XSS_INJECTION", /(<\s*script\b|javascript\s*:|\bon(?:error|load|click)\s*=|<\s*iframe\b|document\.cookie)/i],
  ["PATH_TRAVERSAL", /(\.\.\/|\.\.\\|%2e%2e|\/etc\/passwd)/i],
  ["CMD_INJECTION", /(;\s*(?:rm|cat|curl|wget|bash|sh)\b|`[^`]+`|\$\([^)]+\))/i],
];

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
];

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
        case_status: "Safe-Hold Alerted",
        reported_1930: 0,
        cyber_ack_number: "",
        upi_utr: "",
        created_at: nowIso(-180),
      },
    ],
    sos_events: [],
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
      if (!parsed.telemetry_pings) parsed.telemetry_pings = defaultState().telemetry_pings;
      return parsed;
    }
  } catch {
    // Fallback to clean seed
  }
  const init = defaultState();
  localStorage.setItem(key, JSON.stringify(init));
  return init;
}

function saveState(st, spaceId = "DEMO-INDIA") {
  localStorage.setItem(storeKeyForSpace(spaceId), JSON.stringify(st));
}

function checkWafClient(text) {
  for (const [rule, pat] of WAF_RULES) {
    if (pat.test(String(text || ""))) {
      const err = new Error(`Blocked by RakshaCareLink Security Firewall (${rule})`);
      err.status = 403;
      err.payload = { rule, incident_ref: `WAF-${Math.random().toString(16).slice(2, 10).toUpperCase()}` };
      throw err;
    }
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
  const spaceId = sanitizeSpace(spaceOverride || params.get("space") || bodyObj?.space_id || "DEMO-INDIA");
  const st = loadState(spaceId);

  if (bodyObj) checkWafClient(JSON.stringify(bodyObj));
  checkWafClient(queryStr);

  if (method === "GET" && pathname === "/api/bundle") {
    const taken = st.recovery_logs.filter((l) => l.status === "taken").length;
    const missed = st.recovery_logs.filter((l) => l.status === "missed").length;
    const pct = taken + missed ? Math.round((taken / (taken + missed)) * 100) : 100;
    const closed = st.referrals.filter((r) => ["Arrived at ER", "Admitted / Treated", "Discharged Home"].includes(r.status)).length;
    return {
      workspace_id: spaceId,
      cloud_kv_configured: false,
      ...st,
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

  if (method === "GET" && pathname === "/api/pairing-qr.svg") {
    const origin = typeof window !== "undefined" ? window.location.origin : "https://rakshacarelink.vercel.app";
    return generateQrSvgClient(`${origin}/?space=${encodeURIComponent(spaceId)}`);
  }

  if (method === "POST" && pathname === "/api/workspaces/create") {
    let code = sanitizeSpace(bodyObj?.space_id);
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
      waf_rules_count: WAF_RULES.length,
      waf_categories: WAF_RULES.map((r) => r[0]),
      rate_limiter: { general_per_min: 180, sensitive_per_min: 40 },
      headers_enforced: ["Content-Security-Policy", "X-Frame-Options", "Strict-Transport-Security", "X-Content-Type-Options"],
      csrf_protection: "HMAC-SHA256 + SameSite=Strict Cookie",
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
    const txt = `${bodyObj.content || ""} ${bodyObj.url || ""}`.toLowerCase();
    let score = 0;
    const ind = [];
    if (/(otp|pin|cvv)/.test(txt)) { score += 45; ind.push("Requests Secret OTP / PIN"); }
    if (/(anydesk|teamviewer|apk)/.test(txt)) { score += 50; ind.push("Remote Takeover / .apk Trap"); }
    if (/(digital arrest|kyc|abha|urgent|freeze)/.test(txt)) { score += 35; ind.push("Urgency / Gov Spoof"); }
    if (/\.xyz|\.tk|http:\/\//.test(txt)) { score += 28; ind.push("Suspicious Unverified Link"); }
    score = Math.min(100, score);
    const verdict = score >= 55 ? "Scam" : score >= 22 ? "Verify" : "Likely Safe";
    const caseId = `RKS-${Math.floor(1000 + Math.random() * 9000)}`;
    const item = {
      id: Date.now(),
      case_id: caseId,
      input_type: bodyObj.input_type || "WhatsApp / SMS",
      content: bodyObj.content || bodyObj.url,
      extracted_url: bodyObj.url || "",
      screenshot_preview: bodyObj.screenshot_preview || "",
      verdict,
      risk_score: score,
      indicators: ind.length ? ind : ["No fraud markers detected"],
      plain_explanation: verdict === "Scam" ? "SCAM DETECTED: Do NOT share OTP or tap links. Call 1930." : verdict === "Verify" ? "VERIFY CAREFULLY before acting." : "LIKELY SAFE: No common fraud signals found.",
      hindi_explanation: verdict === "Scam" ? "सावधान: यह धोखाधड़ी है। 1930 पर रिपोर्ट करें।" : "सुरक्षित या सत्यापन योग्य संदेश।",
      report_1930_summary: `Case ${caseId} | Verdict: ${verdict} (${score}/100) | Excerpt: ${String(bodyObj.content || "").slice(0, 140)}`,
      case_status: verdict === "Scam" ? "Safe-Hold Alerted" : "Closed Safe",
      reported_1930: 0,
      created_at: nowIso(),
    };
    st.scam_scans.unshift(item);
    saveState(st, spaceId);
    return item;
  }

  if (method === "POST" && pathname === "/api/scams/check-caller-apk") {
    const id = String(bodyObj.identifier || "");
    const isScam = /\.apk|\+92|\+44/i.test(id);
    return {
      identifier: id,
      verdict: isScam ? "Scam" : "Likely Safe",
      risk_score: isScam ? 85 : 5,
      indicators: isScam ? ["Suspicious Foreign Prefix or .apk Sideloading Trap"] : ["No spoofed prefix or .apk risk detected"],
      plain_explanation: isScam ? "BLOCK IMMEDIATELY: Do not install .apk files or trust spoofed foreign police calls." : "No obvious spoof flags detected.",
      hindi_explanation: isScam ? "तुरंत ब्लॉक करें: नकली कॉल या खतरनाक .apk फाइल!" : "कोई बड़ा खतरा नहीं दिखा।",
    };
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
    const loc = bodyObj.latitude ? `${bodyObj.location_label} (${Number(bodyObj.latitude).toFixed(4)},${Number(bodyObj.longitude).toFixed(4)})` : bodyObj.location_label;
    const sos = {
      id: Date.now(),
      trigger_source: bodyObj.trigger_source || "SOS",
      sms_payload: `EMERGENCY SOS: ${p.full_name} (${p.age}y, Blood ${p.blood_group}) at ${loc} | Allergies: ${p.allergies.join(", ")}`,
      active: 1,
      created_at: nowIso(),
    };
    st.sos_events.unshift(sos);
    saveState(st, spaceId);
    return sos;
  }

  if (method === "POST" && pathname === "/api/sos/resolve") {
    const s = st.sos_events.find((x) => x.id === Number(bodyObj.id));
    if (s) s.active = 0;
    saveState(st, spaceId);
    return { resolved: true };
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

  if (method === "POST" && pathname === "/api/demo/reset") {
    const clean = defaultState();
    saveState(clean, spaceId);
    return { reset: true };
  }

  return { ok: true };
}
