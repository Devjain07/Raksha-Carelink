import { esc } from "./api.js";
import { speakText, stopSpeaking } from "./voice.js";

export const TOUR_STEPS = [
  {
    id: "accessibility",
    mode: "home",
    selector: ".header-actions",
    fallbackSelector: ".site-header",
    badge: "STEP 1 • COMPLETE BEGINNER OVERVIEW",
    badge_hi: "चरण 1 • पूरी ऐप की सरल शुरुआत",
    title: "Welcome! Easy Display, Language & Voice Controls",
    title_hi: "स्वागत है! भाषा, बड़े अक्षर और आवाज़ नियंत्रण",
    body: "New to RakshaCareLink? Think of this app as your family's digital bodyguard & health desk — combining Scam Shield, 1-Tap SOS, Confidential Medical Papers, Hospital Bed Finder, Home Medicine Recovery, Offline Medical ID, and Raksha Mitra AI.",
    body_hi: "रक्षा केयरलिंक आपके परिवार का डिजिटल सुरक्षा और स्वास्थ्य केंद्र है — इसमें स्कैम जांच, 1-टैप SOS, गोपनीय मेडिकल तिजोरी, अस्पताल बेड खोज, दवाइयों का रिकॉर्ड, ऑफ़लाइन मेडिकल कार्ड और रक्षा मित्र AI सब एक साथ हैं।",
    how: [
      "Tap EN / हिन्दी in the top bar to switch the entire app between English and Hindi.",
      "Tap A+ to enlarge all buttons and text, and Contrast for high-visibility viewing.",
      "Tap Read Aloud on the Home screen so Raksha Mitra reads your daily alerts out loud.",
    ],
    how_hi: [
      "ऊपर EN / हिन्दी बटन दबाकर ऐप की भाषा बदलें।",
      "बड़े अक्षरों के लिए A+ और साफ गहरे रंगों के लिए Contrast चुनें।",
      "होम पेज पर Read Aloud दबाकर सभी ज़रूरी अलर्ट बोलकर सुनें।",
    ],
    tip: "Anytime you feel lost, tap Guide Me in the top bar or Ask Raksha Mitra at bottom right.",
    tip_hi: "कभी भी मदद चाहिए तो ऊपर 'Guide Me' या नीचे 'Ask Raksha Mitra' दबाएँ।",
  },
  {
    id: "helplines",
    mode: "home",
    selector: ".helpline-grid",
    fallbackSelector: "#app-root",
    badge: "STEP 2 • 1-TAP NATIONAL HELPLINES",
    badge_hi: "चरण 2 • एक-टैप राष्ट्रीय हेल्पलाइन",
    title: "Official 1-Tap National Emergency Calls (Works Offline)",
    title_hi: "आपातकालीन सरकारी नंबर (बिना इंटरनेट भी)",
    body: "You never have to search phone numbers during a crisis. These four verified government helplines call directly with a single tap on mobile.",
    body_hi: "संकट के समय नंबर खोजने की ज़रूरत नहीं — इन चार सरकारी हेल्पलाइन पर एक टैप से सीधी कॉल लग जाती है।",
    how: [
      "112 — All-in-One Police & Immediate Threat Emergency.",
      "108 — Free 24x7 Medical Emergency Ambulance.",
      "1930 — Cyber Crime Fraud Helpline (call immediately to freeze stolen bank/UPI money).",
      "14567 — National Elder Line dedicated to Senior Citizens.",
    ],
    how_hi: [
      "112 — पुलिस और तत्काल आपातकाल के लिए।",
      "108 — मुफ्त आपातकालीन एम्बुलेंस के लिए।",
      "1930 — साइबर फ्रॉड या बैंक/UPI धोखाधड़ी की रकम रोकने के लिए।",
      "14567 — वरिष्ठ नागरिकों की सरकारी सहायता लाइन।",
    ],
    tip: "Keep this page saved/pinned on your phone so even with zero mobile data you can dial or show your card.",
    tip_hi: "यह सुविधा बिना इंटरनेट के भी उपलब्ध रहती है।",
  },
  {
    id: "make_profile",
    mode: "home",
    selector: "#btn-auth",
    fallbackSelector: ".header-actions",
    badge: "STEP 3 • HOW TO MAKE A PRIVATE PROFILE + 2FA",
    badge_hi: "चरण 3 • निजी प्रोफ़ाइल और 2FA कैसे बनाएँ",
    title: "How to Make Your Private Profile & Lock It with Microsoft Authenticator",
    title_hi: "अपनी निजी प्रोफ़ाइल और Microsoft Authenticator 2FA कैसे सेट करें",
    body: "Create an isolated personal account so nobody else can view, search, or enter your medical ID, SOS events, or scam history. Every sign-in can require a 6-digit rotating code from Microsoft Authenticator.",
    body_hi: "अपना अलग निजी खाता बनाएँ ताकि कोई अन्य व्यक्ति आपका डेटा न देख सके और न ही बिना आपके Microsoft Authenticator कोड के लॉगिन कर सके।",
    how: [
      "1) Click 'Private Profiles' in the top bar -> go to card '2. Create New Private Profile'.",
      "2) Enter a username (e.g. meera.s), your Full Name, a Strong Password (8+ chars with letters & digits), Age, Blood Group, City, and Trusted Phone -> click 'Create Isolated Private Profile'.",
      "3) IMMEDIATELY write down your one-time Recovery Code (RCV-XXXX-XXXX) on paper.",
      "4) Open Microsoft Authenticator on your phone -> tap '+' -> Other account -> scan the QR shown right in your profile -> enter the 6-digit code & click 'Confirm & Activate 2FA'. Now no one else can sign in without your phone!",
    ],
    how_hi: [
      "1) ऊपर 'Private Profiles' दबाएँ और दाईं ओर '2. Create New Private Profile' भरें।",
      "2) यूज़रनेम, पूरा नाम, मजबूत पासवर्ड (8+ अक्षर व नंबर), उम्र, ब्लड ग्रुप, शहर और परिवार का नंबर भरकर 'Create Isolated Private Profile' दबाएँ।",
      "3) स्क्रीन पर दिखने वाला एक-बार का Recovery Code (RCV-...) डायरी में सुरक्षित लिख लें।",
      "4) फोन में Microsoft Authenticator खोलें -> '+' -> Other account दबाकर QR कोड स्कैन करें -> 6-अंक का कोड डालकर 'Confirm & Activate 2FA' दबाएँ। अब कोई भी बिना आपके फोन के लॉगिन नहीं कर पाएगा!",
    ],
    tip: "Forgot password later? Use 'Recover with Backup Code' — your 2FA lock still protects your profile!",
    tip_hi: "पासवर्ड भूलने पर रिकवरी कोड से रीसेट करें — फिर भी 2FA सुरक्षा बनी रहती है।",
    actionType: "open_auth",
    actionLabel: "Open Private Profiles Now",
    actionLabel_hi: "अभी Private Profiles खोलें",
  },
  {
    id: "make_space",
    mode: "home",
    selector: "#btn-space",
    fallbackSelector: ".header-actions",
    badge: "STEP 4 • HOW TO CREATE / PAIR A PRIVATE SPACE",
    badge_hi: "चरण 4 • प्राइवेट फैमिली स्पेस कैसे बनाएँ व जोड़ें",
    title: "How to Create or Join a Shared Private Family Space",
    title_hi: "प्राइवेट फैमिली स्पेस कैसे बनाएँ और परिवार को जोड़ें",
    body: "While Private Profiles lock one personal login with 2FA, a Private Space lets a senior and their trusted caregivers/doctor share ONE live dashboard across phones using a secret Space Code or QR.",
    body_hi: "Private Space के ज़रिए बुज़ुर्ग और उनके परिवार के सदस्य एक ही सीक्रेट कोड या QR से अलग-अलग फोन पर लाइव सुरक्षा और स्वास्थ्य जानकारी देख सकते हैं।",
    how: [
      "1) Click 'Space: ...' (or 'Vault: ...') in the top bar to open the Workspace Manager.",
      "2) Under 'Create Private Family Space', optionally enter a custom code (e.g. SHARMA-HOME) or leave blank to auto-generate, fill patient name/city/phone -> click 'Create Private Space'.",
      "3) Let caregivers scan the displayed Pairing QR Code OR click 'Copy Invite Link' to send them the link.",
      "4) On a caregiver's phone, tap Space -> enter that Space Code under 'Join Existing Space' -> 'Join Space'.",
    ],
    how_hi: [
      "1) ऊपर 'Space' बटन दबाएँ।",
      "2) नया कोड लिखें (जैसे SHARMA-HOME) या खाली छोड़ें, मरीज का नाम, शहर और नंबर भरकर 'Create Private Space' दबाएँ।",
      "3) परिवार के दूसरे फोन से QR कोड स्कैन कराएँ या 'Copy Invite Link' से लिंक भेजें।",
      "4) दूसरे फोन पर Space खोलकर वही कोड 'Join Space' में डालें और जुड़ जाएँ।",
    ],
    tip: "DEMO-INDIA is a shared sample space for trying buttons safely. Create a Private Space or Private Profile for real family use!",
    tip_hi: "अभ्यास के लिए DEMO-INDIA है; असली जानकारी के लिए हमेशा Private Profile या Private Space बनाएँ।",
    actionType: "open_workspace",
    actionLabel: "Open Private Space Manager",
    actionLabel_hi: "अभी Private Space खोलें",
  },
  {
    id: "confidential_vault",
    mode: "vault",
    selector: "#app-root section",
    fallbackSelector: "#app-root",
    badge: "STEP 5 • CONFIDENTIAL DOCS & RECEIPTS",
    badge_hi: "चरण 5 • गोपनीय मेडिकल दस्तावेज़ तिजोरी",
    title: "Confidential Medical Reports, Discharge Papers & Receipts",
    title_hi: "गोपनीय रिपोर्ट, डिस्चार्ज पेपर और पर्चों की सुरक्षित तिजोरी",
    body: "Store lab test PDFs, hospital discharge papers, doctor prescriptions, receipts, and ID scans in an encrypted server vault. Every unlock demands BOTH your account password AND your Microsoft Authenticator 6-digit code.",
    body_hi: "यहाँ लैब रिपोर्ट, अस्पताल डिस्चार्ज पेपर, दवाइयों के पर्चे और बिल पूरी तरह एन्क्रिप्ट होकर सुरक्षित रहते हैं। इन्हें खोलने के लिए पासवर्ड और Microsoft Authenticator 2FA दोनों अनिवार्य हैं।",
    how: [
      "1) First sign in to your Private Profile and activate Microsoft Authenticator 2FA (Step 3).",
      "2) Open the 'Confidential Docs' tab, enter your Password + current 6-digit Authenticator code, and unlock for 15 minutes.",
      "3) Upload reports/prescriptions (image or PDF scanned for hidden malware) or add confidential notes — the AI chatbot cannot access them!",
    ],
    how_hi: [
      "1) पहले अपनी Private Profile में Microsoft Authenticator 2FA चालू करें।",
      "2) 'Confidential Docs' टैब खोलें, अपना पासवर्ड + 6-अंक का 2FA कोड डालकर 15 मिनट के लिए लॉकर अनलॉक करें।",
      "3) सुरक्षित मेडिकल रिपोर्ट, बिल या पर्चे अपलोड करें — AI चैटबॉट भी इन्हें नहीं पढ़ सकता।",
    ],
    tip: "Every PDF and image upload is scanned byte-by-byte to block hidden scripts or virus polyglots.",
    tip_hi: "हर अपलोड की गई फ़ाइल की वायरस और छिपे कोड के लिए जांच होती है।",
  },
  {
    id: "sos",
    mode: "raksha",
    selector: ".sos-banner",
    fallbackSelector: "#app-root",
    badge: "STEP 6 • 5s SOS, SILENT ALERT & COVER SCREEN",
    badge_hi: "चरण 6 • SOS, साइलेंट अलर्ट और कवर स्क्रीन",
    title: "Instant Emergency SOS, Silent Duress & Scammer Cover Screen",
    title_hi: "5-सेकंड SOS, चुपचाप अलर्ट और नकली कॉल कवर स्क्रीन",
    body: "Designed both for sudden medical emergencies and cyber-extortion ('Digital Arrest') video calls where a bully watches your screen.",
    body_hi: "अचानक स्वास्थ्य संकट या 'डिजिटल अरेस्ट' जैसी धमकी भरी वीडियो कॉल में तुरंत सुरक्षा के लिए बनाया गया है।",
    how: [
      "TRIGGER 5s SOS: Counts down 5 seconds so accidental taps can be cancelled, then alerts all family caregivers & sounds a loud siren.",
      "Silent SOS / Duress: Sends an immediate emergency location alert WITHOUT ringing or showing red warnings on your screen.",
      "Cover Screen: Instantly disguises the app as a harmless calculator/clock while silent help is dispatched in the background.",
    ],
    how_hi: [
      "TRIGGER 5s SOS: 5 सेकंड की गिनती के बाद परिवार को अलर्ट और तेज़ सायरन बजाता है।",
      "Silent SOS: स्क्रीन पर बिना कोई शोर या चेतावनी दिखाए चुपचाप परिवार को मदद का संदेश भेजता है।",
      "Cover Screen: डराने वाले कॉलर से स्क्रीन छुपाने के लिए ऐप को तुरंत साधारण कैलकुलेटर जैसा दिखा देता है।",
    ],
    tip: "Never transfer money or stay on 'Digital Arrest' calls — hang up, hit Silent SOS, and dial 1930.",
    tip_hi: "पुलिस/सीबीआई बनकर वीडियो कॉल करने वाले हमेशा नकली होते हैं — कॉल काटें और 1930 पर कॉल करें।",
  },
  {
    id: "scam_shield",
    mode: "raksha",
    selector: "#rc-url-input",
    fallbackSelector: ".grid-2 .card",
    badge: "STEP 7 • SCAM, LINK, UPI & SCREENSHOT SHIELD",
    badge_hi: "चरण 7 • स्कैम, लिंक, UPI और स्क्रीनशॉट जांच",
    title: "Check Any Link, Message, Caller or UPI Before Clicking",
    title_hi: "कोई भी लिंक, मैसेज, UPI या कॉल पहले यहाँ जांचें",
    body: "Detects KYC threats, electricity cut threats, courier scams, fake .apk apps, phishing shortlinks, suspicious caller numbers, and deceptive UPI collect requests — and lets you file a 1930 evidence report.",
    body_hi: "बिजली कटने, बैंक KYC, कूरियर, .apk फाइल, नकली लिंक और UPI ठगी की तुरंत जांच करें और 1930 साइबर रिपोर्ट तैयार करें।",
    how: [
      "1) Copy the suspicious SMS/WhatsApp text, link URL, or phone number (do NOT click the link or install any .apk!).",
      "2) Paste it in Raksha & SOS (or send it to Ask Raksha Mitra) — if you also want domain reputation verification, grant permission when prompted.",
      "3) If flagged Scam, hit 'File 1930 Cyber Report' or 'Block & Quarantine' and freeze bank activity via 1930.",
    ],
    how_hi: [
      "1) संदिग्ध मैसेज, लिंक या फोन नंबर कॉपी करें (लिंक पर क्लिक या .apk इंस्टॉल न करें)।",
      "2) उसे यहाँ पेस्ट करें या रक्षा मित्र से पूछें — वेबसाइट जांच की अनुमति देने पर लाइव डोमेन चेक भी होता है।",
      "3) स्कैम निकलने पर तुरंत 1930 रिपोर्ट बनाएं और धोखेबाज को ब्लॉक लिस्ट में डालें।",
    ],
    tip: "Golden Rule: You NEVER enter your UPI PIN or scan a QR code to RECEIVE money!",
    tip_hi: "याद रखें: पैसे लेने के लिए कभी UPI PIN या QR स्कैन नहीं करना होता!",
  },
  {
    id: "monitor",
    mode: "monitor",
    selector: "#app-root section",
    fallbackSelector: "#app-root",
    badge: "STEP 8 • LIVE FAMILY MONITOR & CHECK-IN TIMER",
    badge_hi: "चरण 8 • परिवार लाइव मॉनिटर और चेक-इन टाइमर",
    title: "Real-Time Device Heartbeat, Chimes & Auto-SOS Timer",
    title_hi: "लाइव फ़ोन स्थिति और ऑटो-SOS सुरक्षा टाइमर",
    body: "Trusted caregivers can see the senior's phone battery %, live heartbeat timestamp, city/coordinates, RED vitals alerts, and active Check-In countdown timers refreshing automatically every 5 seconds.",
    body_hi: "विश्वसनीय परिजन हर 5 सेकंड में वरिष्ठ सदस्य के फोन की बैटरी, लोकेशन पिंग और सेफ्टी चेक-इन टाइमर लाइव देख सकते हैं।",
    how: [
      "Tap 'Send Heartbeat Now' (or leave Auto-Beacon active) to share live battery & location.",
      "Arm a 'Safety Check-In Timer' (e.g. 15 mins when taking a cab); if not confirmed in time with your PIN, SOS fires automatically!",
    ],
    how_hi: [
      "'Send Heartbeat Now' से तुरंत लोकेशन व बैटरी स्थिति भेजें।",
      "अकेले बाहर जाने पर 'Safety Check-In Timer' लगाएँ — समय पर पिन न डालने पर SOS अपने आप सक्रिय हो जाता है।",
    ],
    tip: "Enable Live Chimes on a caregiver tablet to hear an immediate tone on any SOS or RED vital alert.",
    tip_hi: "परिवार के फोन पर Live Alerts चालू रखें ताकि हर आपात सूचना पर घंटी बजे।",
  },
  {
    id: "referral",
    mode: "referral",
    selector: "#app-root section",
    fallbackSelector: "#app-root",
    badge: "STEP 9 • HOSPITAL BEDS & 108 DISPATCH",
    badge_hi: "चरण 9 • अस्पताल बेड और 108 एम्बुलेंस",
    title: "Smart Hospital Routing, Bed Locks & 2G SMS Handoff",
    title_hi: "सही अस्पताल चयन, बेड लॉक और 2G SMS रेफरल",
    body: "Helps families and ASHA/clinic workers choose the best nearby hospital with real-time matching blood stock and ICU/Oxygen beds, lock a bed for 30 minutes, and print QR + 2G SMS tokens.",
    body_hi: "खून की उपलब्धता, ICU/ऑक्सीजन बेड और दूरी के हिसाब से सही अस्पताल खोजें, 30 मिनट के लिए बेड बुक करें और 2G SMS टोकन पाएँ।",
    how: [
      "Select urgency, patient vitals, and required blood group -> click 'Create & Route Smart Referral'.",
      "Review top matched hospitals, reserve an available bed, and hand over the Referral QR / SMS code at triage.",
    ],
    how_hi: [
      "मरीज के लक्षण व ब्लड ग्रुप भरकर अस्पताल सुझाव पाएँ।",
      "उपलब्ध बेड लॉक करें और 108 एम्बुलेंस को रेफरल कोड दिखाएँ।",
    ],
    tip: "Works smoothly with hospital FHIR R4 records so ER doctors see pre-arrival vitals immediately.",
    tip_hi: "अस्पताल पहुँचने से पहले ही डॉक्टर को जरूरी जानकारी मिल जाती है।",
  },
  {
    id: "recovery",
    mode: "recovery",
    selector: "#app-root section",
    fallbackSelector: "#app-root",
    badge: "STEP 10 • HOME RECOVERY, MEDS & CAREGIVERS",
    badge_hi: "चरण 10 • घर पर देखभाल, दवाइयाँ और परिजन",
    title: "Discharge Medication Reconciliation, Vitals Zones & Tiers",
    title_hi: "दवाइयों का सही मिलान, BP/शुगर और देखभाल अधिकार",
    body: "Prevents dangerous mix-ups after hospital discharge by labeling newly added, dose-changed, continued, and STOPPED medicines, tracking daily vitals zones (GREEN/YELLOW/RED), and enforcing role-based caregiver permissions.",
    body_hi: "अस्पताल से लौटने के बाद कौन सी दवा नई है, किसकी मात्रा बदली और कौन सी बंद हुई — साफ दिखाता है। BP, SpO2 और शुगर से ग्रीन/येलो/रेड ज़ोन भी जांचता है।",
    how: [
      "Check the Medications list and tap 'Taken' or 'Skipped' for Morning/Night doses.",
      "Log daily BP, SpO2 (%), and Blood Sugar to check safety escalation zones.",
      "Assign Caregiver Tiers (Tier 1 View-Only, Tier 2 Med Logger, Tier 3 Emergency Admin).",
    ],
    how_hi: [
      "सुबह/रात की दवा खाने पर 'Taken' या 'Skipped' दर्ज करें।",
      "रोज़ाना BP, ऑक्सीजन और शुगर भरकर सुरक्षित ज़ोन जांचें।",
    ],
    tip: "STOPPED medicines are also flagged red on your Emergency Card so doctors never give conflicting drugs.",
    tip_hi: "बंद की गई दवाइयाँ आपके इमरजेंसी कार्ड पर भी लाल चेतावनी में दिखती हैं।",
  },
  {
    id: "emergency",
    mode: "emergency",
    selector: "#ice-full-card",
    fallbackSelector: "#app-root section",
    badge: "STEP 11 • OFFLINE MEDICAL I.C.E. CARD & FHIR",
    badge_hi: "चरण 11 • ऑफ़लाइन मेडिकल ID और वॉलेट कार्ड",
    title: "Professional Paramedic I.C.E. Card, Wallet Pass & FHIR R4",
    title_hi: "प्रोफेशनल इमरजेंसी मेडिकल कार्ड, वॉलेट कार्ड और QR",
    body: "Shows Paramedics your Blood Group, Red-Alert Severe Allergies, Stopped Contraindicated Drugs, Active Medications, Latest Vitals, ABHA ID, 1-Tap ICE Family Call, Printable Wallet Card, Offline QR, and Hospital HL7 FHIR R4 export.",
    body_hi: "डॉक्टर व एम्बुलेंस के लिए आपका ब्लड ग्रुप, गंभीर एलर्जी, वर्जित दवाइयाँ, चालू दवाइयाँ, नवीनतम जांच और ऑफ़लाइन QR कार्ड — प्रिंट या जेब वाले वॉलेट कार्ड के रूप में।",
    how: [
      "Click 'Print Full EMS Card' for a hospital sheet or 'Print Pocket Wallet ICE Card' for a cut-out wallet card.",
      "Use 'Copy Text Summary' to instantly paste your emergency sheet into family WhatsApp/SMS.",
      "Download official HL7 FHIR R4 JSON at the bottom when visiting any digital ABDM hospital.",
    ],
    how_hi: [
      "पूरी रिपोर्ट के लिए 'Print Full EMS Card' या पर्स में रखने के लिए 'Print Pocket Wallet ICE Card' प्रिंट करें।",
      "'Copy Text Summary' दबाकर तुरंत परिवार को WhatsApp/SMS से पूरा विवरण भेजें।",
    ],
    tip: "This card stays cached offline in your browser — it works even inside hospital basements without signal.",
    tip_hi: "यह मेडिकल कार्ड बिना नेटवर्क के भी हमेशा आपके फोन में खुलता है।",
  },
  {
    id: "security_assistant",
    mode: "security",
    selector: "#btn-assistant-fab",
    fallbackSelector: "#app-root section",
    badge: "STEP 12 • ENTERPRISE FIREWALL & RAKSHA MITRA AI",
    badge_hi: "चरण 12 • एंटरप्राइज़ फ़ायरवॉल और रक्षा मित्र AI",
    title: "Enterprise Cyber Firewall & Your 24x7 Raksha Mitra AI",
    title_hi: "एंटरप्राइज़ फ़ायरवॉल और आपकी रक्षा मित्र AI सहायक",
    body: "A multi-layer OWASP Firewall shields this app against SQLi, XSS, malware polyglots, vulnerability scanners, forbidden HTTP methods, IDOR, and prompt jailbreaks — with a live Attack Simulator here. Meanwhile, Ask Raksha Mitra controls app features by voice/text, checks links/scams with your permission, and answers general real-world questions safely.",
    body_hi: "मजबूत एंटरप्राइज़ फ़ायरवॉल हैकर्स, वायरस और स्कैनर बोट्स को तुरंत ब्लॉक करता है। साथ ही नीचे 'Ask Raksha Mitra' से आप बोलकर या लिखकर स्कैम जांच, SOS, रिमाइंडर और सामान्य ज्ञान के प्रश्न पूछ सकते हैं।",
    how: [
      "On this Security tab, click any Simulator button or enter a custom payload to watch the Firewall block it live.",
      "Tap 'Ask Raksha Mitra' (bottom right) anytime — it can switch screens, start this Guide, trigger SOS, arm timers, or verify scam messages/links (asking permission before web lookups!).",
    ],
    how_hi: [
      "Security टैब पर किसी भी हमला परीक्षण बटन को दबाकर लाइव फ़ायरवॉल सुरक्षा देखें।",
      "नीचे दाईं ओर 'Ask Raksha Mitra' दबाएँ — वह स्कैम जांचती है, गाइड खोलती है और आपके हर सवाल का सुरक्षित उत्तर देती है।",
    ],
    tip: "Guide Complete! Your Raksha Mitra never exposes passwords, private keys, or Confidential Docs to anyone.",
    tip_hi: "पूरा गाइड समाप्त! रक्षा मित्र कभी भी आपके पासवर्ड या गोपनीय दस्तावेज़ किसी को नहीं बताती।",
  },
];

const QUICK_TRACKS = [
  { label: "Overview", label_hi: "शुरुआत", step: 0 },
  { label: "Make Profile + 2FA", label_hi: "प्रोफ़ाइल + 2FA", step: 2 },
  { label: "Private Space", label_hi: "प्राइवेट स्पेस", step: 3 },
  { label: "Confidential Docs", label_hi: "गोपनीय तिजोरी", step: 4 },
  { label: "SOS & Scams", label_hi: "SOS व स्कैम", step: 5 },
  { label: "ICE Card", label_hi: "मेडिकल कार्ड", step: 10 },
  { label: "Firewall & AI", label_hi: "फ़ायरवॉल व AI", step: 11 },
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
        <span id="tour-badge" class="tour-badge">STEP 1 OF 12</span>
        <div class="tour-top-btns">
          <button id="tour-voice-toggle" class="tour-mini-btn active" type="button" title="Toggle Spoken Step Guidance">🔊 Voice On</button>
          <button id="tour-close-btn" class="tour-close-x" type="button" aria-label="Close Guided Tour">✕</button>
        </div>
      </div>
      <div id="tour-tracks" class="tour-tracks" aria-label="Jump to Guide Topic"></div>
      <div id="tour-dots" class="tour-dots" aria-label="Tour Step Progress"></div>
      <h2 id="tour-step-title" class="tour-step-title"></h2>
      <p id="tour-step-body" class="tour-step-body"></p>
      <ol id="tour-step-how" class="tour-step-how hidden"></ol>
      <div id="tour-step-tip" class="tour-step-tip"></div>
      <div class="tour-actions">
        <button id="tour-prev-btn" class="btn btn-outline" type="button">← Back</button>
        <button id="tour-replay-btn" class="btn btn-outline" type="button">🔊 Listen</button>
        <button id="tour-action-btn" class="btn btn-teal hidden" type="button"></button>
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

  const vh = window.innerHeight;
  const targetMidY = top + h / 2;
  if (vh > 520) {
    if (targetMidY > vh * 0.55) {
      card.style.top = "14px";
      card.style.bottom = "auto";
    } else {
      card.style.top = "auto";
      card.style.bottom = "14px";
    }
  } else {
    card.style.top = "auto";
    card.style.bottom = "10px";
  }
}

function resolveStartIndex(topic) {
  const low = String(topic || "").toLowerCase();
  if (!low) return 0;
  if (/(make.*profile|create.*profile|private.*profile|account|2fa|authenticator|register|sign\s*in)/.test(low)) return 2;
  if (/(private.*space|workspace|pair|family.*space|join.*space|share.*qr)/.test(low)) return 3;
  if (/(confidential|vault|report|discharge|prescription|receipt|document)/.test(low)) return 4;
  if (/(sos|silent|cover|emergency call)/.test(low)) return 5;
  if (/(scam|upi|link|message|caller|apk)/.test(low)) return 6;
  if (/(monitor|heartbeat|battery|gps|check-?in)/.test(low)) return 7;
  if (/(hospital|referral|bed|108|ambulance)/.test(low)) return 8;
  if (/(recovery|medicine|med|vital|tier)/.test(low)) return 9;
  if (/(ice|medical id|medical card|wallet|fhir|abha|emergency card)/.test(low)) return 10;
  if (/(security|waf|firewall|assistant|mitra)/.test(low)) return 11;
  if (/(helpline|112|1930|14567)/.test(low)) return 1;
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

  const asstDrawer = document.getElementById("assistant-drawer");
  if (asstDrawer && !asstDrawer.classList.contains("hidden")) {
    asstDrawer.classList.add("hidden");
  }

  let index = topic ? resolveStartIndex(topic) : Math.max(0, Math.min(TOUR_STEPS.length - 1, Number(startStep) || 0));
  let voiceEnabled = true;

  const badgeEl = document.getElementById("tour-badge");
  const tracksEl = document.getElementById("tour-tracks");
  const titleEl = document.getElementById("tour-step-title");
  const bodyEl = document.getElementById("tour-step-body");
  const howEl = document.getElementById("tour-step-how");
  const tipEl = document.getElementById("tour-step-tip");
  const dotsEl = document.getElementById("tour-dots");
  const prevBtn = document.getElementById("tour-prev-btn");
  const nextBtn = document.getElementById("tour-next-btn");
  const actionBtn = document.getElementById("tour-action-btn");
  const replayBtn = document.getElementById("tour-replay-btn");
  const voiceToggleBtn = document.getElementById("tour-voice-toggle");
  const closeBtn = document.getElementById("tour-close-btn");

  const speakStep = () => {
    const step = TOUR_STEPS[index];
    const ctx = getCtx();
    const isHi = ctx.lang === "hi";
    const howList = isHi ? step.how_hi || [] : step.how || [];
    const text = isHi
      ? `${step.title_hi}. ${step.body_hi} ${howList.join(" ")} ${step.tip_hi}`
      : `${step.title}. ${step.body} ${howList.join(" ")} ${step.tip}`;
    speakText(text, isHi ? "hi-IN" : "en-IN");
  };

  const renderStep = async () => {
    const step = TOUR_STEPS[index];
    const ctx = getCtx();
    const isHi = ctx.lang === "hi";

    if (ctx.mode !== step.mode && ctx.setMode) {
      await ctx.setMode(step.mode);
    }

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

    const howItems = isHi ? step.how_hi || [] : step.how || [];
    if (howEl) {
      if (howItems.length) {
        howEl.innerHTML = howItems.map((item) => `<li>${esc(item)}</li>`).join("");
        howEl.classList.remove("hidden");
      } else {
        howEl.innerHTML = "";
        howEl.classList.add("hidden");
      }
    }

    tipEl.textContent = isHi ? step.tip_hi : step.tip;

    if (tracksEl) {
      tracksEl.innerHTML = QUICK_TRACKS.map(
        (tr) =>
          `<button class="tour-track-chip ${index === tr.step ? "active" : ""}" data-tour-track="${tr.step}" type="button">${esc(isHi ? tr.label_hi : tr.label)}</button>`
      ).join("");
      tracksEl.querySelectorAll("[data-tour-track]").forEach((btn) => {
        btn.addEventListener("click", () => {
          index = Number(btn.getAttribute("data-tour-track")) || 0;
          renderStep();
        });
      });
    }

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

    if (actionBtn) {
      if (step.actionType) {
        actionBtn.textContent = isHi ? step.actionLabel_hi || step.actionLabel : step.actionLabel;
        actionBtn.classList.remove("hidden");
        actionBtn.onclick = () => {
          stopGuidedTour();
          const curCtx = getCtx();
          if (step.actionType === "open_auth" && curCtx?.openAuthModal) {
            curCtx.openAuthModal();
          } else if (step.actionType === "open_workspace" && curCtx?.openWorkspaceModal) {
            curCtx.openWorkspaceModal();
          }
        };
      } else {
        actionBtn.classList.add("hidden");
        actionBtn.onclick = null;
      }
    }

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
