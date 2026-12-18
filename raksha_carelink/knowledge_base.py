"""Scam heuristics, caller/APK guards, senior literacy simulator, national helplines, and first-aid protocols."""

from __future__ import annotations

SCAM_PATTERNS: list[tuple[str, int, str]] = [
    (r"\b(otp|cvv|pin|mpin|upi ?pin|atm ?pin)\b", 42, "Requests Secret OTP / Banking PIN"),
    (r"\b(anydesk|teamviewer|quicksupport|rustdesk|screen ?share)\b", 48, "Remote Screen-Share Takeover Trap"),
    (r"\b(abha|ayushman|pm-?jay|kyc|aadhaar|pan ?card|e-?challan|electricity.*disconnect|jeevan ?pramaan|pension)\b", 28, "Government / Bank / Utility Impersonation"),
    (r"\b(digital ?arrest|cbi|ncb|customs|parcel seized|drugs found|police ?case|warrant)\b", 44, "Fear / Digital Arrest Extortion Script"),
    (r"\b(urgent(?:ly)?|within \d+ ?(hour|hr|min)|immediately|last warning|cancel|freeze|suspend|block)\b", 24, "Artificial Panic Deadline"),
    (r"\b(don'?t tell|keep secret|stay on (?:the )?call|do not disconnect|no family)\b", 36, "Isolation & Secrecy Coercion"),
    (r"\b(lottery|cashback|won rs|claim reward|refund.*click|prize)\b", 26, "Fake Refund / Prize Lure"),
    (r"(\*401\*|\*\*21\*|\*\*61\*|\*\*67\*|call ?forward(?:ing)?|divert.*otp)", 58, "USSD Call-Forwarding / OTP Hijack Trap (*401*/**21*)"),
    (r"\b(lost (?:my )?phone|calling from (?:friend|new|hospital) number|don'?t call my old number)\b", 42, "Voice-Clone / Impersonated Relative Emergency Lure"),
    (r"\b(telegram.*task|like and earn|prepaid task|double.*money|guaranteed.*profit)\b", 36, "Fake Task / Telegram Investment Fraud"),
    (r"\b(fedex|dhl|blue ?dart)\b.*\b(parcel|customs|illegal|aadhaar|seized)\b", 45, "Fake Courier / Customs Parcel Extortion"),
    (r"\.(?:apk|exe|bat|scr|vbs|ps1|msi)\b", 55, "Malicious Executable / .apk Sideloading Trap"),
]

SUSPICIOUS_TLDS = (
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".click", ".info", ".co", ".buzz", ".loan", ".work",
    ".online", ".site", ".vip", ".shop", ".live", ".club", ".icu", ".rest", ".support",
)
URL_SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "ow.ly", "rebrand.ly")
SPOOF_KEYWORDS = (
    "sbi", "hdfc", "icici", "axis", "abha", "pmjay", "ayushman", "rbi", "police", "kyc", "upi",
    "uidai", "trai", "customs", "paytm", "phonepe", "gpay", "amazon", "flipkart", "irctc",
    "indiapost", "epfo", "incometax", "parivahan", "challan", "refund", "reward", "prize", "claim",
)
SUSPICIOUS_URL_PATH_KEYWORDS = (
    "login", "signin", "verify", "kyc", "claim", "reward", "prize", "refund", "update",
    "account", "wallet", "bonus", "gift", "offer", "unlock", "suspend", "appeal",
)
BRAND_OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "rbi": ("rbi.org.in",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "gpay": ("pay.google.com", "google.com"),
    "amazon": ("amazon.in", "amazon.com"),
    "flipkart": ("flipkart.com",),
    "uidai": ("uidai.gov.in",),
    "aadhaar": ("uidai.gov.in",),
    "abha": ("abdm.gov.in", "nha.gov.in"),
    "ayushman": ("pmjay.gov.in", "nha.gov.in"),
    "pmjay": ("pmjay.gov.in", "nha.gov.in"),
    "indiapost": ("indiapost.gov.in",),
    "irctc": ("irctc.co.in",),
    "epfo": ("epfindia.gov.in",),
    "incometax": ("incometax.gov.in",),
    "parivahan": ("parivahan.gov.in",),
    "cybercrime": ("cybercrime.gov.in",),
    "npci": ("npci.org.in",),
}
OFFICIAL_DOMAINS = (
    "sbi.co.in",
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "rbi.org.in",
    "paytm.com",
    "phonepe.com",
    "pay.google.com",
    "google.com",
    "amazon.in",
    "amazon.com",
    "flipkart.com",
    "irctc.co.in",
    "indiapost.gov.in",
    "epfindia.gov.in",
    "incometax.gov.in",
    "parivahan.gov.in",
    "abdm.gov.in",
    "nha.gov.in",
    "pmjay.gov.in",
    "uidai.gov.in",
    "cybercrime.gov.in",
    "sancharsaathi.gov.in",
    "npci.org.in",
    "digilocker.gov.in",
    "gov.in",
    "nic.in",
)
UPI_CONSUMER_HANDLES = ("@ybl", "@oksbi", "@okaxis", "@okicici", "@okhdfcbank", "@paytm", "@ibl", "@axl", "@upi", "@apl")
DANGEROUS_EXTENSIONS = (".apk", ".exe", ".bat", ".scr", ".vbs", ".ps1", ".msi")

SPOOF_CALL_PREFIXES = ("+92", "+44", "+1", "+855", "+66", "+84", "0092", "0044")
TELEMARKETER_PREFIXES = ("140", "+91140", "+91-140")
TRAI_VERIFIED_SUFFIXES = ("-G", "-S", "-T")  # Gov, Service, Transactional verified SMS headers

NATIONAL_HELPLINES: list[dict[str, str]] = [
    {"number": "112", "name": "Universal Emergency", "hindi": "आपातकालीन सेवा", "desc": "Police, Fire & General Emergency"},
    {"number": "108", "name": "Medical Ambulance", "hindi": "108 एम्बुलेंस", "desc": "Emergency Rural & District Ambulance"},
    {"number": "1930", "name": "Cyber Fraud Helpline", "hindi": "साइबर धोखाधड़ी", "desc": "Golden-Hour Financial Scam Freeze"},
    {"number": "14567", "name": "Elder Line", "hindi": "वरिष्ठ नागरिक सहायता", "desc": "Senior Citizen Support & Care"},
    {"number": "181", "name": "Women Helpline", "hindi": "महिला हेल्पलाइन", "desc": "24x7 Safety & Distress Support"},
    {"number": "1098", "name": "Childline", "hindi": "चाइल्डलाइन", "desc": "Emergency Child Protection"},
]

SENIOR_SCAM_QUIZ: list[dict[str, object]] = [
    {
        "id": "q1",
        "prompt": "A buyer sends a UPI QR code and says: 'Scan this QR and enter your UPI PIN to RECEIVE ₹5,000 advance.'",
        "hindi_prompt": "एक व्यक्ति QR कोड भेजकर कहता है: '₹5,000 पाने के लिए यह QR स्कैन करें और UPI PIN डालें।'",
        "answer": "SCAM",
        "lesson": "TRAP! Entering a UPI PIN ALWAYS sends money OUT of your bank account — you NEVER enter a PIN to receive money.",
    },
    {
        "id": "q2",
        "prompt": "Someone sends 'RTO_eChallan_Notice.apk' on WhatsApp asking you to install the file to check a traffic fine.",
        "hindi_prompt": "व्हाट्सएप पर 'RTO_eChallan_Notice.apk' फाइल आती है और चालान देखने के लिए इंस्टॉल करने को कहा जाता है।",
        "answer": "SCAM",
        "lesson": "TRAP! Unknown .apk files read your SMS OTPs and hijack banking apps. Never install .apk files from WhatsApp.",
    },
    {
        "id": "q3",
        "prompt": "You receive an official SMS from 'AD-SBIINB-S' saying your routine statement is ready inside your bank's official app (no urgent link).",
        "hindi_prompt": "'AD-SBIINB-S' से सामान्य मैसेज आता है कि आपका मासिक स्टेटमेंट आधिकारिक बैंक ऐप में उपलब्ध है (कोई जल्दबाज़ी लिंक नहीं)।",
        "answer": "SAFE",
        "lesson": "SAFE PATTERN: Verified '-S' / '-T' / '-G' header, zero panic deadline, and directs you to open your official app yourself.",
    },
    {
        "id": "q4",
        "prompt": "A caller claims to be a courier/telecom officer and asks you to dial '*401*9876543210#' on your keypad to reactivate parcel delivery.",
        "hindi_prompt": "कॉल करने वाला कूरियर या टेलीकॉम अधिकारी बनकर कहता है कि डिलीवरी चालू करने के लिए '*401*9876543210#' डायल करें।",
        "answer": "SCAM",
        "lesson": "TRAP! Dialing *401* or **21* forwards ALL your incoming calls and bank OTPs to the scammer! Dial ##002# immediately to cancel call forwarding.",
    },
    {
        "id": "q5",
        "prompt": "A 'Police Video Call' orders you to lock your door, stay on video, and NOT tell your family while paying a 'security verification deposit'.",
        "hindi_prompt": "वीडियो कॉल पर नकली पुलिस कहती है कि दरवाज़ा बंद रखें, परिवार को कुछ न बताएं और 'वेरिफिकेशन डिपॉज़िट' तुरंत भेजें।",
        "answer": "SCAM",
        "lesson": "TRAP! Real police NEVER conduct 'Digital Arrest' on WhatsApp/Skype or demand secrecy from family. Use Raksha Silent SOS or Duress PIN immediately!",
    },
]

OFFLINE_FIRST_AID: list[dict[str, object]] = [
    {
        "id": "cardiac",
        "title": "Chest Pain / Suspected Heart Attack",
        "hindi_title": "सीने में दर्द / हार्ट अटैक की आशंका",
        "urgency": "CRITICAL",
        "steps": [
            "Help the person sit upright calmly (W-position); loosen tight collar/belt.",
            "Call 112 / 108 ambulance immediately. Do NOT drive yourself.",
            "Ask if they already took Aspirin at a clinic — avoid duplicate dosing without medical advice.",
            "Show the Offline Medical ID & Referral QR to paramedics immediately on arrival.",
        ],
        "hindi_steps": [
            "व्यक्ति को आराम से सीधा बैठाएं और तंग कपड़े ढीले करें।",
            "तुरंत 112 या 108 एम्बुलेंस को कॉल करें। खुद गाड़ी न चलाएं।",
            "यदि क्लिनिक में पहले ही एस्पिरिन दी जा चुकी है तो दोबारा न दें।",
            "एम्बुलेंस आने पर तुरंत ऑफ़लाइन मेडिकल ID और QR कार्ड दिखाएं।",
        ],
    },
    {
        "id": "stroke",
        "title": "Stroke Check (F.A.S.T. Protocol)",
        "hindi_title": "लकवा / स्ट्रोक जांच (F.A.S.T.)",
        "urgency": "CRITICAL",
        "steps": [
            "F — Face: Ask them to smile. Does one side droop?",
            "A — Arms: Ask to raise both arms. Does one drift downward?",
            "S — Speech: Ask to repeat a simple sentence. Is speech slurred?",
            "T — Time: Note exact symptom start time and transfer to District Hospital CT-scan unit immediately.",
        ],
        "hindi_steps": [
            "F — चेहरा: मुस्कुराने को कहें; क्या एक तरफ चेहरा झुक रहा है?",
            "A — हाथ: दोनों हाथ ऊपर उठाने को कहें; क्या एक हाथ नीचे गिरता है?",
            "S — बोली: एक वाक्य बोलने को कहें; क्या आवाज़ लड़खड़ा रही है?",
            "T — समय: लक्षण शुरू होने का समय लिखें और तुरंत जिला अस्पताल ले जाएं।",
        ],
    },
    {
        "id": "hypo",
        "title": "Low Blood Sugar (Hypoglycemia < 70 mg/dL)",
        "hindi_title": "शुगर कम होना (हाइपोग्लाइसीमिया)",
        "urgency": "HIGH",
        "steps": [
            "If conscious and able to swallow, give 15g fast sugar (3 tsp sugar in water or half glass fruit juice).",
            "Wait 15 minutes and re-check blood sugar if glucometer is available.",
            "If unconscious or drowsy, do NOT pour liquids in mouth — turn on side and call 112 / 108.",
        ],
        "hindi_steps": [
            "यदि व्यक्ति होश में है तो 3 चम्मच चीनी पानी में घोलकर या आधा गिलास जूस दें।",
            "15 मिनट बाद दोबारा शुगर जांचें।",
            "बेहोशी में मुंह में पानी या मीठा न डालें — करवट पर लिटाएं और 112/108 पर कॉल करें।",
        ],
    },
    {
        "id": "bleeding",
        "title": "Severe Bleeding / Trauma",
        "hindi_title": "तेज़ रक्तस्राव / चोट",
        "urgency": "HIGH",
        "steps": [
            "Apply firm, continuous direct pressure over the wound using clean cloth or gauze.",
            "Do NOT remove soaked cloth — layer fresh cloth on top and keep pressing.",
            "Keep injured limb elevated if no fracture is suspected, and log exact time of injury for hospital triage.",
        ],
        "hindi_steps": [
            "साफ कपड़े से घाव पर लगातार सीधा दबाव बनाए रखें।",
            "भीगे हुए कपड़े को न हटाएं — ऊपर से दूसरा साफ कपड़ा रखकर दबाएं।",
            "अस्पताल ट्राइएज के लिए चोट लगने का समय नोट करें।",
        ],
    },
]
