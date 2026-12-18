"""Raksha Mitra — Full-capability AI Virtual Assistant with app action execution, complete feature knowledge, and live internet search."""

from __future__ import annotations

import json
import os
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .db import Database, get_database_for_space
from .engines import (
    build_referral_payload,
    build_sos_sms_payload,
    classify_scam_input,
    decode_sms_token,
    evaluate_recovery_vital,
    inspect_caller_or_apk,
    inspect_upi_payload,
    parse_discharge_summary,
    recommend_hospital,
)
from .knowledge_base import NATIONAL_HELPLINES, OFFLINE_FIRST_AID

APP_FEATURE_GUIDE: dict[str, dict[str, Any]] = {
    "home": {
        "title": "Home Dashboard & Accessibility",
        "summary": (
            "Shows live closed-loop referral metrics, overdue transit watch, flagged scam count, adherence compliance ring, "
            "and 1-tap national emergency helplines (112 Universal, 108 Ambulance, 1930 Cyber Fraud, 14567 Elder Line, 181 Women, 1098 Childline). "
            "Header controls provide English/Hindi switching, A+ larger text, High Contrast mode, natural Read Aloud, Patient Setup, and Private Family Workspace pairing."
        ),
        "keywords": ("home", "helpline", "112", "108", "14567", "181", "1098", "accessibility", "hindi", "contrast", "font", "workspace", "space"),
    },
    "monitor": {
        "title": "Live Multi-Phone Monitor & Telemetry",
        "summary": (
            "Syncs every 5 seconds with BroadcastChannel and optional Upstash Redis cross-phone persistence. Tracks live phone battery, GPS coordinates, "
            "4G/WiFi network type, 30s Auto-Beacon heartbeats, alert chimes, Coercion/Silent Duress PIN alerts, armed Dead-Man Check-In timers, and active hospital referral corridors."
        ),
        "keywords": ("monitor", "telemetry", "heartbeat", "battery", "gps", "beacon", "chime", "upstash", "redis", "sync"),
    },
    "raksha": {
        "title": "Raksha Scam Shield & Offline SOS",
        "summary": (
            "Protects elders from cyber fraud and physical emergencies: 3-tier Scam Classifier (RKS-* cases, SHA-256 evidence seals, 1930/Chakshu dossiers, 24h Family Safe-Hold), "
            "UPI QR & Handle Auditor (detects PIN-to-receive traps and hidden amount tampering), Caller/USSD (*401*/**21* + ##002# reset)/TRAI SMS Header (-G/-S/-T/-P)/Anti-APK Guard, "
            "Personal Quarantine Blocklist, 5s SOS Countdown, Silent Covert SOS, Cover Screen decoy, Distress Siren, PBKDF2 Safe-PIN & Coercion Duress PIN Vault (5-attempt lockout), "
            "Medical Privacy Redaction, Dead-Man's Check-In Timer, 6-step Golden-Hour UPI Freeze Checklist, 5-question Senior Scam Quiz, and Offline First-Aid Protocols."
        ),
        "keywords": ("scam", "sos", "duress", "pin", "dead-man", "deadman", "check-in", "upi", "ussd", "401", "apk", "blocklist", "quarantine", "1930", "chakshu", "siren", "cover", "first aid", "first-aid", "quiz"),
    },
    "referral": {
        "title": "Clinic → Hospital SBAR Referrals & 108 Bed Lock",
        "summary": (
            "Creates Rural PHC SBAR referrals (RCL-*) with automated MEWS acuity scoring, Maternal-Trauma clinical decision support (35% blood-reserve warning, Pre-eclampsia, Shock Index >= 1.0), "
            "Smart Hospital Recommender (matching blood bank O-/type stock, EmOC/OT readiness, ICU/Trauma/Maternity beds, distance/ETA), 30-minute bed lock + 108 ambulance dispatch, "
            "offline 2G SMS handoff tokens & QR codes, and Mandatory No-Refusal ACK/NACK accountability."
        ),
        "keywords": ("referral", "sbar", "mews", "hospital", "bed", "108", "ambulance", "maternal", "emoc", "nack", "ack", "blood bank", "sms token"),
    },
    "recovery": {
        "title": "Home Recovery, Med Reconciliation & Caregiver Tiers",
        "summary": (
            "Parses hospital discharge summaries into an editable safeguard card highlighting Newly Added, Dose Changed, Continued, and Discontinued medications. "
            "Tracks adherence traffic light (GREEN >= 85%, YELLOW >= 60%, RED), longitudinal vitals escalation (BP/SpO2/sugar), and patient-controlled RBAC tiers "
            "(Tier 1 View-Only, Tier 2 Dose Logger, Tier 3 Full Care Manager)."
        ),
        "keywords": ("recovery", "discharge", "medication", "medicine", "dose", "adherence", "vitals", "tier", "rbac", "caregiver"),
    },
    "emergency": {
        "title": "Offline ICE Medical Card & HL7 FHIR R4",
        "summary": (
            "Provides a printable ABDM-compatible Offline Emergency Medical ID showing ABHA ID, blood group, severe paramedic allergy warnings, chronic conditions, trusted contacts, and Offline ICE QR. "
            "Generates live HL7 FHIR R4 JSON bundles (Patient, ServiceRequest, Observation, MedicationAdministration) for hospital EHR integration."
        ),
        "keywords": ("ice", "fhir", "abha", "abdm", "medical id", "ehr", "allergy", "qr", "print"),
    },
    "security": {
        "title": "Enterprise OWASP WAF, Private User Isolation & Zero-Knowledge Vault",
        "summary": (
            "Defends every request with an 11-category WAF & Anti-Malware Shield (SQLi, XSS, Path Traversal, CMD, SSRF, SSTI/Prototype Pollution, XXE, NoSQLi, Malware/Polyglot Upload Guard, CRLF Header Guard, JSON DoS limit) "
            "plus adaptive IP Threat Quarantine, PBKDF2-SHA256 (200k) Multi-User Private Profiles with HttpOnly HMAC sessions and Strict Anti-IDOR Isolation (zero cross-user access), "
            "stateless HMAC-SHA256 CSRF + Origin check, rate limiting, strict CSP/HSTS, SHA-256 hash-chained audit logs, and PBKDF2 + AES-256-GCM Zero-Knowledge Vault."
        ),
        "keywords": ("waf", "csrf", "csp", "audit", "chain", "vault", "aes", "pbkdf2", "owasp", "rate limit", "security", "firewall", "virus", "malware", "account", "login", "register", "private profile", "idor"),
    },
}

CURATED_DOMAIN_KNOWLEDGE: list[tuple[tuple[str, ...], str, str]] = [
    (
        ("digital arrest", "cbi call", "customs scam", "parcel scam"),
        "Digital Arrest Scam Prevention",
        "In India, law enforcement agencies (CBI, Police, NCB, Customs, RBI) NEVER conduct arrests, questioning, or 'verification deposits' over WhatsApp/Skype video calls or ask you to stay isolated from family. Disconnect immediately, use Raksha Silent SOS or Duress PIN if pressured, and call 1930 or report on cybercrime.gov.in.",
    ),
    (
        ("1930", "chakshu", "sanchar saathi", "cybercrime"),
        "India 1930 Cyber Helpline & Chakshu Portal",
        "Dial 1930 within the 'Golden Hour' (first 60-120 minutes) after any financial fraud with your transaction UTR, amount, and bank details so the National Cyber Crime Reporting Portal (cybercrime.gov.in) can freeze fraudulent transfers. Suspected scam calls/SMS/WhatsApp links can also be reported on Sanchar Saathi's Chakshu portal.",
    ),
    (
        ("*401*", "**21*", "call forwarding", "##002#"),
        "Call-Forwarding OTP Hijack (*401* / **21*)",
        "Scammers trick people into dialing USSD codes like *401*<number># or **21*<number># pretending to verify a courier or SIM. This silently diverts incoming calls and voice bank OTPs to the attacker. Dial ##002# on any mobile phone to immediately erase all conditional and unconditional call forwarding.",
    ),
    (
        ("abha", "abdm", "ayushman", "pm-jay", "pmjay", "hfr", "hpr"),
        "ABDM / ABHA & PM-JAY Health Stack",
        "ABHA (Ayushman Bharat Health Account) is a 14-digit digital health ID linking records across clinics and hospitals under ABDM, alongside HFR (Health Facility Registry) and HPR (Healthcare Professionals Registry). Official portals use .gov.in domains and never ask for bank PINs or .apk installs.",
    ),
    (
        ("sbar", "mews", "triage"),
        "SBAR Clinical Handoff & MEWS Acuity Score",
        "SBAR stands for Situation, Background, Assessment, Recommendation — a WHO/NHS-endorsed structured handoff reducing miscommunication between rural clinics and hospital ERs. MEWS (Modified Early Warning Score) combines blood pressure, heart rate, and oxygen saturation to prioritize CRITICAL (>=4) and PRIORITY (>=2) transfers.",
    ),
    (
        ("clopidogrel", "aspirin", "ibuprofen", "atorvastatin", "metformin"),
        "Post-Discharge Cardiac & Diabetes Medication Safety",
        "Clopidogrel and Aspirin are antiplatelet blood thinners that prevent heart-stent or coronary clots; NSAIDs like Ibuprofen are commonly discontinued on discharge because combining them with blood thinners increases stomach bleeding risk. Always follow your reconciled discharge card and consult your physician before changing doses.",
    ),
    (
        ("fhir", "hl7", "interoperability"),
        "HL7 FHIR R4 Healthcare Interoperability",
        "FHIR R4 (Fast Healthcare Interoperability Resources) is the global REST/JSON healthcare data exchange standard adopted by ABDM. RakshaCareLink exports Patient, ServiceRequest, Observation, and MedicationAdministration resources cleanly.",
    ),
    (
        ("owasp", "waf", "csrf", "aes-256", "pbkdf2"),
        "OWASP Application Security & Zero-Knowledge Encryption",
        "RakshaCareLink enforces OWASP Top 10 protections: input validation WAF, HMAC-SHA256 CSRF protection, strict Content-Security-Policy (script-src 'self'), SHA-256 chained audit logs, and PBKDF2 + AES-256-GCM browser-only encryption where plaintext never reaches the server.",
    ),
]


def _strip_html(raw: str) -> str:
    txt = re.sub(r"<[^>]+>", " ", str(raw or ""))
    return re.sub(r"\s+", " ", txt).strip()


def _extract_search_topic(query: str) -> str:
    q = str(query or "").strip()
    q = re.sub(
        r"^(?:hey\s+raksha\s+mitra|raksha\s+mitra|assistant|please|can\s+you|could\s+you|tell\s+me|explain|search\s+(?:the\s+)?(?:web|internet|online)\s+(?:for|about)?|look\s+up|find\s+out|what\s+(?:is|are)|who\s+(?:is|are)|how\s+does|define)\s+",
        "",
        q,
        flags=re.I,
    )
    q = re.sub(r"[?!.]+$", "", q).strip()
    return q[:120]


def fetch_internet_knowledge(query: str, timeout: float = 3.0) -> dict[str, Any]:
    """Fetch clean, safe, factual summary from public HTTPS knowledge APIs (Wikipedia + DuckDuckGo)."""
    topic = _extract_search_topic(query)
    if len(topic) < 2:
        return {"found": False, "title": "", "summary": "", "url": "", "source": ""}

    headers = {"User-Agent": "RakshaCareLink-Assistant/1.0 (+https://github.com/Devjain07/Raksha-Carelink)"}

    # 1. Try Wikipedia OpenSearch -> REST Summary API
    try:
        search_url = (
            "https://en.wikipedia.org/w/api.php?action=opensearch&limit=3&namespace=0&format=json&search="
            + urllib.parse.quote(topic)
        )
        req = urllib.request.Request(search_url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            opensearch = json.loads(resp.read().decode("utf-8"))
        titles = opensearch[1] if isinstance(opensearch, list) and len(opensearch) >= 2 else []
        if titles:
            best_title = str(titles[0]).replace(" ", "_")
            sum_url = f"https://en.wikipedia.org/api/rest_v1/page/summary/{urllib.parse.quote(best_title)}"
            req2 = urllib.request.Request(sum_url, headers=headers, method="GET")
            with urllib.request.urlopen(req2, timeout=timeout) as resp2:
                summary_data = json.loads(resp2.read().decode("utf-8"))
            extract = _strip_html(summary_data.get("extract", ""))
            page_url = str(summary_data.get("content_urls", {}).get("desktop", {}).get("page", ""))
            if extract and page_url.startswith("https://"):
                return {
                    "found": True,
                    "title": str(summary_data.get("title") or titles[0]),
                    "summary": extract[:650],
                    "url": page_url,
                    "source": "Wikipedia Live",
                }
    except (urllib.error.URLError, ValueError, TimeoutError, OSError):
        pass

    # 2. Fallback to DuckDuckGo Instant Answer API
    try:
        ddg_url = (
            "https://api.duckduckgo.com/?q="
            + urllib.parse.quote(topic)
            + "&format=json&no_html=1&skip_disambig=1"
        )
        req = urllib.request.Request(ddg_url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            ddg = json.loads(resp.read().decode("utf-8"))
        abstract = _strip_html(ddg.get("AbstractText", ""))
        abs_url = str(ddg.get("AbstractURL", ""))
        heading = str(ddg.get("Heading") or topic)
        if abstract:
            return {
                "found": True,
                "title": heading,
                "summary": abstract[:650],
                "url": abs_url if abs_url.startswith("https://") else "",
                "source": str(ddg.get("AbstractSource") or "DuckDuckGo Instant Answer"),
            }
    except (urllib.error.URLError, ValueError, TimeoutError, OSError):
        pass

    return {"found": False, "title": "", "summary": "", "url": "", "source": ""}


def _optional_llm_synthesis(
    user_message: str,
    draft_reply: str,
    web_info: dict[str, Any] | None,
    bundle: dict[str, Any],
) -> str | None:
    """Optionally polish informational answers via Gemini or OpenAI if API keys exist in Vercel env vars."""
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not gemini_key and not openai_key:
        return None

    context_blob = (
        f"Patient: {bundle['profile']['full_name']} ({bundle['profile']['age']}y, Blood {bundle['profile']['blood_group']}). "
        f"Active SOS: {sum(1 for s in bundle['sos_events'] if s['active'])}. "
        f"Base factual answer: {draft_reply}"
    )
    if web_info and web_info.get("found"):
        context_blob += f"\nInternet reference ({web_info['source']} - {web_info['title']}): {web_info['summary']}"

    system_prompt = (
        "You are Raksha Mitra, the helpful built-in AI assistant for RakshaCareLink (senior safety, 1930 cyber scam defense, "
        "108/SBAR hospital referrals, recovery tracking, and OWASP security). Answer clearly, concisely, and empathetically using ONLY the provided facts."
    )

    if gemini_key:
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={urllib.parse.quote(gemini_key)}"
            body = json.dumps(
                {
                    "contents": [
                        {"role": "user", "parts": [{"text": f"{system_prompt}\n\nContext:\n{context_blob}\n\nUser: {user_message}"}]}
                    ],
                    "generationConfig": {"temperature": 0.25, "maxOutputTokens": 320},
                }
            ).encode("utf-8")
            req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=4.5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
            if text:
                return text
        except Exception:
            pass

    if openai_key:
        try:
            body = json.dumps(
                {
                    "model": os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": f"Context:\n{context_blob}\n\nUser: {user_message}"},
                    ],
                    "temperature": 0.25,
                    "max_tokens": 320,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                "https://api.openai.com/v1/chat/completions",
                data=body,
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {openai_key}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=4.5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = data["choices"][0]["message"]["content"].strip()
            if text:
                return text
        except Exception:
            pass

    return None


def _match_app_knowledge(low: str) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for _, info in APP_FEATURE_GUIDE.items():
        if any(kw in low for kw in info["keywords"]):
            hits.append((info["title"], info["summary"]))
    return hits[:3]


def _match_curated_domain(low: str) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for kws, title, desc in CURATED_DOMAIN_KNOWLEDGE:
        if any(kw in low for kw in kws):
            hits.append((title, desc))
    return hits[:2]


def _extract_pin(text: str) -> str:
    m = re.search(r"\bpin\s*(?:is|=|:)?\s*(\d{4,8})\b", text, re.I)
    return m.group(1) if m else ""


def _build_status_brief(db: Database, bundle: dict[str, Any]) -> str:
    p = bundle["profile"]
    active_sos = [s for s in bundle["sos_events"] if s["active"]]
    duress_count = sum(1 for s in active_sos if s.get("duress_triggered"))
    scam_count = sum(1 for s in bundle["scam_scans"] if s["verdict"] == "Scam")
    unfiled_scams = sum(1 for s in bundle["scam_scans"] if s["verdict"] == "Scam" and not s.get("reported_1930"))
    open_refs = [r for r in bundle["referrals"] if r["status"] in ("Referred", "In Transit")]
    latest_vital = bundle["recovery_vitals"][-1] if bundle["recovery_vitals"] else None
    vital_str = (
        f"BP {latest_vital['systolic']}/{latest_vital['diastolic']}, "
        f"SpO2 {latest_vital['spo2']}%, Zone {latest_vital['escalation_zone']}"
        if latest_vital
        else "No vitals yet"
    )
    chain = db.verify_audit_chain()
    sec = bundle["sos_security"]
    return (
        f"Workspace {bundle['workspace_id']} status for {p['full_name']} ({p['age']}y, Blood {p['blood_group']}, ABHA {p['abha_id']}):\n"
        f"• SOS Guard: {len(active_sos)} active SOS ({duress_count} duress), Safe-PIN Lock {'ON' if sec['pin_lock_enabled'] else 'OFF'}.\n"
        f"• Scam Shield: {scam_count} scam(s) flagged ({unfiled_scams} unfiled to 1930), {len(bundle['threat_blocklist'])} item(s) quarantined.\n"
        f"• Referrals: {len(open_refs)} open transfer(s) out of {len(bundle['referrals'])} total.\n"
        f"• Recovery: {vital_str}.\n"
        f"• App Security: OWASP WAF active, SHA-256 Audit Chain {'VERIFIED' if chain['valid'] else 'ALERT'} ({chain['checked_entries']} entries)."
    )


def get_assistant_capabilities() -> dict[str, Any]:
    return {
        "name": "Raksha Mitra",
        "cloud_tts": bool(os.environ.get("OPENAI_API_KEY", "").strip()),
        "modes": ["App Action Executor", "Full Feature Expert", "Live Internet Knowledge Search", "Natural Female Voice"],
        "features_covered": [v["title"] for v in APP_FEATURE_GUIDE.values()],
        "sample_commands": [
            "Summarize my full workspace status",
            "Check if this SMS is a scam: Dial *401*9876543210# for KYC",
            "Audit UPI upi://pay?pa=sbi-refund@ybl&am=25000&tn=Verify%201",
            "Send silent SOS right now",
            "Arm 15 minute safety check-in timer",
            "Find best hospital for Cardiology blood B+",
            "Log vitals BP 134/82 SpO2 97 sugar 120",
            "Verify SHA-256 audit chain",
            "Switch to Hindi and read page aloud",
            "What is Digital Arrest and how does 1930 work?",
        ],
    }


def synthesize_neural_speech(text: str, speed: float = 1.0) -> tuple[bytes, str] | None:
    """Optionally synthesize studio female AI speech (OpenAI tts-1 nova) when OPENAI_API_KEY is configured."""
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    clean = str(text or "").strip()[:1200]
    if not api_key or not clean:
        return None
    safe_speed = max(0.75, min(1.3, float(speed or 1.0)))
    body = json.dumps(
        {
            "model": os.environ.get("OPENAI_TTS_MODEL", "tts-1"),
            "input": clean,
            "voice": os.environ.get("OPENAI_TTS_VOICE", "nova"),
            "speed": safe_speed,
            "response_format": "mp3",
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        "https://api.openai.com/v1/audio/speech",
        data=body,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            audio = resp.read()
            if audio:
                return audio, "audio/mpeg"
    except (urllib.error.URLError, ValueError, TimeoutError, OSError):
        return None
    return None


def handle_assistant_chat(
    db: Database,
    message: str,
    context: dict[str, Any] | None = None,
    client_ip: str = "127.0.0.1",
) -> dict[str, Any]:
    """Understand natural language command or question, execute app actions live, and ground with web knowledge."""
    raw = str(message or "").strip()
    low = raw.lower()
    ctx = context or {}
    allow_web = bool(ctx.get("allow_web", True))
    bundle = db.get_bundle()
    actions: list[dict[str, Any]] = []
    executed: list[str] = []
    citations: list[dict[str, str]] = []
    reply = ""
    refresh_needed = False

    def result(text: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "reply": text,
            "actions": actions,
            "executed": executed,
            "citations": citations,
            "refresh_needed": refresh_needed,
            "data": data or {},
        }

    # 1. Explicit UI / Accessibility / Navigation Commands
    if re.search(r"\b(switch|change|set|translate|speak)\b.*\bhindi\b|\bहिन्दी\b", low):
        actions.append({"type": "set_lang", "lang": "hi"})
        executed.append("Switched interface language to Hindi")
        return result("Switched RakshaCareLink to Hindi (हिन्दी) mode. All labels, first-aid steps, and voice prompts are now in Hindi.")

    if re.search(r"\b(switch|change|set)\b.*\benglish\b", low):
        actions.append({"type": "set_lang", "lang": "en"})
        executed.append("Switched interface language to English")
        return result("Switched RakshaCareLink back to English mode.")

    if re.search(r"\b(larger|bigger|increase|xl)\b.*\b(font|text|size)\b|\ba\+\b", low):
        actions.append({"type": "set_font", "xl": True})
        executed.append("Enabled XL Elder-Friendly Font")
        return result("Enabled extra-large (A+) readable text across all screens.")

    if re.search(r"\b(normal|smaller|reset|decrease)\b.*\b(font|text|size)\b", low):
        actions.append({"type": "set_font", "xl": False})
        executed.append("Restored standard font size")
        return result("Restored standard text size.")

    if re.search(r"\b(enable|turn on|activate|toggle)\b.*\bhigh contrast\b|\bcontrast mode\b", low):
        enable = not bool(re.search(r"\b(off|disable)\b", low))
        actions.append({"type": "set_contrast", "enable": enable})
        executed.append(f"{'Enabled' if enable else 'Disabled'} High Contrast Mode")
        return result(f"High Contrast visual accessibility mode is now {'ON' if enable else 'OFF'}.")

    if re.search(r"\b(stop reading|stop voice|be quiet|mute voice)\b", low):
        actions.append({"type": "stop_reading"})
        executed.append("Stopped Read Aloud playback")
        return result("Stopped Read Aloud speech playback.")

    if re.search(r"\b(read aloud|read this page|read screen|speak summary)\b", low):
        actions.append({"type": "read_aloud"})
        executed.append("Started Natural Read Aloud on active screen")
        return result("Reading the current screen summary aloud in a natural voice now.")

    if re.search(r"\b(open|edit|show)\b.*\b(patient setup|profile|medical profile)\b", low):
        actions.append({"type": "open_profile"})
        executed.append("Opened Patient Setup modal")
        return result("Opened the Personalize Safety & Medical Profile editor.")

    if re.search(r"\b(open|show)\b.*\b(pair|qr pair|private space|family space)\b", low) and "create" not in low:
        actions.append({"type": "open_workspace"})
        executed.append("Opened Private Space & Phone Pairing modal")
        return result("Opened Multi-Phone & Family Workspaces so you can create a space or scan the pairing QR.")

    if re.search(r"\b(cover screen|decoy screen|hide screen|wellness cover)\b", low):
        enable = not bool(re.search(r"\b(off|close|exit|hide cover|disable)\b", low))
        actions.append({"type": "navigate", "mode": "raksha"})
        actions.append({"type": "toggle_decoy", "enable": enable})
        executed.append(f"{'Activated' if enable else 'Closed'} Discreet Cover Screen")
        return result("Discreet Cover Screen toggled on Raksha Scam & SOS." if enable else "Closed the Discreet Cover Screen.")

    # 2. SOS & Personal Safety Actions (check questions vs commands carefully!)
    is_question = bool(re.match(r"^(?:what|how|why|when|explain|tell me about|does)\b", low))

    if not is_question and re.search(r"\b(silent sos|covert sos|quiet sos|send silent)\b", low):
        sos_sec = bundle["sos_security"]
        sos_ref = f"SOS-{secrets.token_hex(2).upper()}"
        loc = bundle["profile"]["village_or_city"]
        sms_payload = build_sos_sms_payload(
            bundle["profile"], loc, None, None, redact_medical=bool(sos_sec["redact_medical_sms"]), sos_ref=sos_ref
        )
        sos_id = db.create_sos(
            "Raksha Mitra Silent SOS",
            None,
            None,
            loc,
            sms_payload,
            silent_mode=True,
            redact_medical=bool(sos_sec["redact_medical_sms"]),
            sos_ref=sos_ref,
        )
        db.log_audit("ASSISTANT_SOS", "TRIGGER_SILENT_SOS", sos_ref, client_ip, "ACTIVE")
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "raksha"})
        executed.append(f"Dispatched Silent Covert SOS ({sos_ref})")
        return result(
            f"Silent Covert SOS ({sos_ref}) dispatched with zero sound or countdown. Caregivers see it on Live Monitor immediately. Offline SMS prepared: {sms_payload}",
            {"sos_id": sos_id, "sos_ref": sos_ref},
        )

    if not is_question and re.search(r"\b(trigger sos|send sos|emergency sos|help me sos|activate sos)\b", low):
        actions.append({"type": "open_sos_countdown"})
        executed.append("Opened 5-Second SOS Countdown")
        return result("Opened the 5-second Emergency SOS countdown! Tap Cancel within 5 seconds if this was accidental, or Send Now.")

    if not is_question and re.search(r"\b(resolve|clear|cancel|close|mark)\b.*\bsos\b", low):
        active_sos = [s for s in bundle["sos_events"] if s["active"]]
        if not active_sos:
            return result("There is currently no active SOS alert to resolve.")
        pin = _extract_pin(raw)
        res = db.resolve_sos(active_sos[0]["id"], pin=pin, client_ip=client_ip)
        if not res.get("ok"):
            return result(f"Could not resolve SOS: {res.get('error')}. Include your Safe-PIN like: 'resolve SOS with PIN 1234'.")
        refresh_needed = True
        executed.append("Processed SOS resolution")
        if res.get("duress_silent"):
            actions.append({"type": "mask_sos", "sos_id": active_sos[0]["id"]})
            return result("SOS cleared safely on this screen.")
        db.log_audit("ASSISTANT_SOS", "RESOLVE_SOS", f"sos_{active_sos[0]['id']}", client_ip, "RESOLVED")
        return result("Active SOS alert marked safe and resolved cleanly.")

    if not is_question and re.search(r"\b(distress siren|play siren|sound siren|turn on siren|stop siren)\b", low):
        enable = not bool(re.search(r"\b(stop|off|mute|disable)\b", low))
        actions.append({"type": "toggle_siren", "enable": enable})
        executed.append(f"{'Started' if enable else 'Stopped'} Distress Siren")
        return result(f"Distress audio siren {'activated' if enable else 'stopped'}.")

    if not is_question and re.search(r"\b(arm|start|set)\b.*\b(timer|check-?in|dead-?man|watch)\b", low):
        dur_secs = 300
        m_sec = re.search(r"(\d+)\s*(?:sec|second|seconds)\b", low)
        m_min = re.search(r"(\d+)\s*(?:min|minute|minutes)\b", low)
        if m_sec:
            dur_secs = int(m_sec.group(1))
        elif m_min:
            dur_secs = int(m_min.group(1)) * 60
        item = db.create_safety_checkin("Raksha Mitra Safety Watch", dur_secs, client_ip=client_ip)
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "raksha"})
        executed.append(f"Armed Dead-Man Check-In Timer ({dur_secs}s)")
        return result(
            f"Armed Dead-Man's Safety Check-In Timer for {dur_secs} seconds (expires {item['expires_at']}). Confirm before expiry or SOS triggers automatically.",
            item,
        )

    if not is_question and re.search(r"\b(confirm check-?in|i'?m safe|check in safe)\b", low):
        armed = [c for c in bundle["safety_checkins"] if c["status"] == "ARMED"]
        if not armed:
            return result("No armed safety check-in timer is currently active.")
        pin = _extract_pin(raw)
        res = db.confirm_safety_checkin(armed[0]["id"], pin=pin, client_ip=client_ip)
        if not res.get("ok"):
            return result(f"Could not confirm check-in: {res.get('error')}")
        refresh_needed = True
        executed.append("Confirmed Dead-Man Safety Check-In")
        return result("Safety check-in confirmed! Your Dead-Man watchdog timer is now cleared.")

    if not is_question and re.search(r"\bset\b.*\bsafe ?pin\b", low):
        pin = _extract_pin(raw) or (re.search(r"\b(\d{4,8})\b", raw).group(1) if re.search(r"\b(\d{4,8})\b", raw) else "")
        if not pin:
            return result("Specify a 4-8 digit PIN, e.g., 'Set Safe PIN to 1234'.")
        ok, msg, _, sec_pub = db.update_sos_security({"safe_pin": pin, "pin_lock_enabled": True}, client_ip=client_ip)
        refresh_needed = ok
        if ok:
            actions.append({"type": "navigate", "mode": "raksha"})
            executed.append("Configured & Armed Family Safe-PIN Lock")
        return result(msg if ok else f"Could not update Safe-PIN: {msg}", sec_pub)

    # 3. Scam, UPI, Caller/APK, Blocklist, 1930 Actions
    if not is_question and re.search(r"\b(block|quarantine)\b\s+([^\s,;]+)", low):
        m_blk = re.search(r"\b(?:block|quarantine)\b\s+(?:number|domain|url|upi|apk|sender)?\s*([^\s,;]+)", raw, re.I)
        target = m_blk.group(1).strip() if m_blk else ""
        if target and target.lower() not in ("list", "blocklist", "threat", "scammer"):
            itype = "UPI ID" if "@" in target else ("APK / File" if target.lower().endswith(".apk") else ("Domain / URL" if "." in target and not target.lstrip("+").replace("-", "").isdigit() else "Phone Number"))
            item = db.add_blocklist_item(itype, target, reason="Blocked via Raksha Mitra assistant", added_by="Raksha Mitra")
            db.log_audit("ASSISTANT_SHIELD", "ADD_BLOCKLIST_ITEM", item["normalized_value"][:40], client_ip, "BLOCKED")
            refresh_needed = True
            actions.append({"type": "navigate", "mode": "raksha"})
            executed.append(f"Quarantined {item['indicator_value']} to Blocklist")
            return result(f"Quarantined '{item['indicator_value']}' ({itype}) to your Personal Blocklist. Any future check matching it will automatically score 100/100 Scam.", item)

    if not is_question and ("upi://" in low or re.search(r"\b(audit|check|inspect)\b.*\bupi\b", low)):
        upi_m = re.search(r"(upi://pay\?[^\s]+|\b[a-z0-9._-]{2,}@[a-z0-9]{2,}\b)", raw, re.I)
        target = upi_m.group(1) if upi_m else raw
        res = inspect_upi_payload(target, context=raw, blocklist=db.get_blocklist())
        db.log_audit("ASSISTANT_UPI", f"INSPECT_UPI_{res['verdict'].upper().replace(' ', '_')}", target[:40], client_ip, "OK")
        actions.append({"type": "navigate", "mode": "raksha"})
        executed.append(f"Audited UPI payload ({res['verdict']} {res['risk_score']}/100)")
        return result(
            f"UPI Audit Result: {res['verdict'].upper()} ({res['risk_score']}/100). {res['plain_explanation']} Signals: {', '.join(res['indicators'])}.",
            res,
        )

    if not is_question and (
        re.search(r"\b(check|scan|classify|verify)\b.*\b(scam|sms|message|link|url|whatsapp|text)\b", low)
        or re.search(r"https?://[^\s]+", raw, re.I)
    ):
        payload_txt = re.sub(r"^(?:check|scan|classify|verify)\s+(?:if\s+)?(?:this\s+)?(?:message|sms|link|url|text)?\s*(?:is\s+a\s+scam)?\s*[:\-]?\s*", "", raw, flags=re.I).strip() or raw
        res = classify_scam_input("Assistant Scan", payload_txt, blocklist=db.get_blocklist())
        sid, case_id = db.save_scam_scan(res)
        db.log_audit("ASSISTANT_SCAM", f"CLASSIFY_{res['verdict'].upper().replace(' ', '_')}", case_id, client_ip, "OK")
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "raksha"})
        executed.append(f"Scanned message -> Case {case_id} ({res['verdict']} {res['risk_score']}/100)")
        return result(
            f"Case {case_id}: Verdict is {res['verdict'].upper()} (Risk {res['risk_score']}/100). {res['plain_explanation']} Signals: {', '.join(res['indicators'])}. Evidence Seal: {res['evidence_hash'][:16]}.",
            {"id": sid, "case_id": case_id, **res},
        )

    if not is_question and re.search(r"\b(check|screen|scan)\b.*\b(caller|number|apk|exe|ussd|header)\b|(\*401\*|\*\*21\*|\.[a-z]{2,4}\.apk\b|\.apk\b)", low):
        cand_m = re.search(r"(\*401\*[^\s]+|\*\*21\*[^\s]+|\+?\d[\d\-\s]{6,}\d|[A-Za-z0-9_.\-]+\.(?:apk|exe|bat|scr)|[A-Z]{2}-[A-Z0-9]{4,8}-[GSTP])", raw)
        target = cand_m.group(1).strip() if cand_m else raw
        res = inspect_caller_or_apk(target, context=raw, blocklist=db.get_blocklist())
        db.log_audit("ASSISTANT_CALLER", f"SCREEN_{res['verdict'].upper().replace(' ', '_')}", target[:40], client_ip, "OK")
        actions.append({"type": "navigate", "mode": "raksha"})
        executed.append(f"Screened caller/file ({res['verdict']} {res['risk_score']}/100)")
        return result(
            f"Caller / APK Guard: {res['verdict'].upper()} ({res['risk_score']}/100) for '{target}'. {res['plain_explanation']} Signals: {', '.join(res['indicators'])}.",
            res,
        )

    if not is_question and re.search(r"\b(file|report|mark)\b.*\b1930\b", low):
        unfiled = [s for s in bundle["scam_scans"] if s["verdict"] != "Likely Safe" and not s["reported_1930"]]
        if not unfiled:
            return result("All flagged scam cases are already reported to 1930.")
        ack_m = re.search(r"\b(ACK[-\w]+)\b", raw, re.I)
        utr_m = re.search(r"\b(\d{10,16})\b", raw)
        db.mark_scam_reported(unfiled[0]["id"], ack_number=ack_m.group(1) if ack_m else "", utr=utr_m.group(1) if utr_m else "")
        db.log_audit("ASSISTANT_SCAM", "FILE_1930_REPORT", unfiled[0]["case_id"], client_ip, "OK")
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "raksha"})
        executed.append(f"Marked {unfiled[0]['case_id']} as Reported to 1930")
        return result(f"Saved 1930 filing status for Case {unfiled[0]['case_id']}.")

    # 4. Hospital Referral, Bed Lock & Live Monitor Actions
    if not is_question and re.search(r"\b(recommend|find|best|nearest)\b.*\bhospital\b", low):
        spec = "Obstetrics" if any(w in low for w in ("maternal", "pregnant", "obstetric", "ob")) else ("Orthopedics" if any(w in low for w in ("ortho", "trauma", "fracture")) else "Cardiology")
        bg_m = re.search(r"\b(AB[+-]|A[+-]|B[+-]|O[+-])\b", raw, re.I)
        bg = bg_m.group(1).upper() if bg_m else bundle["profile"]["blood_group"]
        is_mat = spec == "Obstetrics" or "maternal" in low
        ranked = recommend_hospital(bundle["hospital_beds"], specialty=spec, blood_group=bg, is_maternal=is_mat)
        best = ranked[0]
        actions.append({"type": "navigate", "mode": "referral"})
        executed.append(f"Ranked {len(ranked)} hospitals for {spec} ({bg})")
        return result(
            f"Best Hospital Match for {spec} (Blood {bg}{', Maternal EmOC' if is_mat else ''}): {best['hospital_name']} — ETA {best['eta_minutes']} min, Ambulance {best['ambulance_unit']}, Readiness: {', '.join(best['reasons'])}.",
            {"recommendations": ranked},
        )

    if not is_question and re.search(r"\b(reserve|lock)\b.*\bbed\b", low):
        ref_m = re.search(r"\b(RCL-\d{4})\b", raw, re.I)
        code = ref_m.group(1).upper() if ref_m else (bundle["referrals"][0]["referral_code"] if bundle["referrals"] else "")
        if not code:
            return result("No referral code found to lock a bed for. Create a referral first.")
        hosp_name = bundle["hospital_beds"][0]["hospital_name"]
        for h in bundle["hospital_beds"]:
            if h["hospital_name"].lower().split()[0] in low:
                hosp_name = h["hospital_name"]
                break
        bed_type = "Maternity / NICU Bed" if "matern" in low else ("Oxygen / HDU Bed" if "oxygen" in low or "hdu" in low else ("Trauma / Ortho Bed" if "trauma" in low else "ICU / CCU Bed"))
        lock = db.reserve_bed_and_ambulance(code, hosp_name, bed_type)
        if lock is None:
            return result(f"No {bed_type} currently available at {hosp_name}. Ask me to 'find best hospital' for alternatives.")
        db.log_audit("ASSISTANT_108", "LOCK_BED_AND_AMBULANCE", f"{code}@{hosp_name}", client_ip, "LOCKED")
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "referral"})
        executed.append(f"Locked {bed_type} at {hosp_name} for {code}")
        return result(f"Locked {bed_type} for {code} at {hosp_name} (30-min hold) and dispatched 108 unit {lock['ambulance_unit']} (ETA {lock['eta_minutes']}m).", lock)

    if re.search(r"\b(RCL-\d{4})\b", raw, re.I):
        code = re.search(r"\b(RCL-\d{4})\b", raw, re.I).group(1).upper()
        ref = db.get_referral_by_code(code)
        if ref:
            actions.append({"type": "navigate", "mode": "referral"})
            executed.append(f"Looked up referral {code}")
            return result(
                f"Referral {code}: {ref['patient_name']} ({ref['patient_age']}y, {ref['blood_group']}) — {ref['urgency']} (MEWS {ref['mews_score']}). "
                f"Status: {ref['status']} | {ref['from_clinic']} → {ref['to_hospital']} | Given: {', '.join(ref['given_treatments']) or 'None'}.",
                ref,
            )

    if "|" in raw and raw.upper().startswith("RCL-"):
        decoded = decode_sms_token(raw)
        actions.append({"type": "navigate", "mode": "referral"})
        executed.append(f"Decoded offline SMS token {decoded['referral_code']}")
        return result(f"Decoded 2G SMS Handoff {decoded['referral_code']}: {decoded['patient_summary']} ({decoded['blood_group']}), Urgency {decoded['urgency']}, BP {decoded['bp']}, SpO2 {decoded['spo2']}%.", decoded)

    if not is_question and re.search(r"\b(send|push)\b.*\b(heartbeat|ping|location ping)\b", low):
        actions.append({"type": "send_ping"})
        actions.append({"type": "navigate", "mode": "monitor"})
        executed.append("Triggered live mobile telemetry heartbeat")
        return result("Sending live device battery, network, and GPS heartbeat to Live Monitor now.")

    # 5. Home Recovery: Log Vitals, Dose, Discharge Parse
    if not is_question and re.search(r"\b(log|record|save)\b.*\b(vitals|bp|blood pressure|spo2|sugar)\b", low):
        bp_m = re.search(r"\b(\d{2,3})\s*/\s*(\d{2,3})\b", raw)
        spo2_m = re.search(r"\bspo2\s*[:=]?\s*(\d{2,3})\b", low)
        sugar_m = re.search(r"\bsugar\s*[:=]?\s*(\d{2,3})\b", low)
        sys_v = int(bp_m.group(1)) if bp_m else 128
        dia_v = int(bp_m.group(2)) if bp_m else 82
        spo2_v = int(spo2_m.group(1)) if spo2_m else 97
        sugar_v = int(sugar_m.group(1)) if sugar_m else 122
        zone = evaluate_recovery_vital(sys_v, dia_v, spo2_v, sugar_v, raw)
        vid = db.add_recovery_vital(
            {"systolic": sys_v, "diastolic": dia_v, "spo2": spo2_v, "sugar": sugar_v, "escalation_zone": zone, "symptom_note": "Logged via Raksha Mitra"}
        )
        db.log_audit("ASSISTANT_RECOVERY", f"LOG_VITALS_{zone}", f"vital_{vid}", client_ip, "OK")
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "recovery"})
        executed.append(f"Logged vitals BP {sys_v}/{dia_v} SpO2 {spo2_v}% ({zone} Zone)")
        return result(f"Saved recovery vitals: BP {sys_v}/{dia_v} mmHg, SpO2 {spo2_v}%, Sugar {sugar_v} mg/dL → Escalation Zone: {zone}.")

    if not is_question and re.search(r"\b(log|mark)\b.*\b(taken|missed)\b", low):
        plan = bundle["recovery_plans"][0] if bundle["recovery_plans"] else None
        if not plan:
            return result("No active recovery plan exists yet.")
        med_name = plan["medications"][0]["name"]
        for m in plan["medications"]:
            if m["name"].split()[0].lower() in low:
                med_name = m["name"]
                break
        status_val = "missed" if "missed" in low else "taken"
        lid = db.log_recovery_dose(plan["id"], med_name, status_val, "Raksha Mitra (Tier 3)", 3, reason="")
        db.log_audit("ASSISTANT_RECOVERY", "LOG_RECOVERY_DOSE", med_name, client_ip, "OK")
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "recovery"})
        executed.append(f"Logged {med_name} as {status_val}")
        return result(f"Logged {med_name} as {status_val.upper()} on your recovery tracker.", {"id": lid})

    if not is_question and re.search(r"\bparse discharge\b", low):
        txt = re.sub(r"^.*?parse discharge\s*[:\-]?\s*", "", raw, flags=re.I).strip() or "Diagnosis: Recovery\nNEW: Tab Clopidogrel 75mg OD morning"
        draft = parse_discharge_summary(txt, bundle["profile"]["full_name"])
        actions.append({"type": "navigate", "mode": "recovery"})
        executed.append(f"Parsed {len(draft['medications'])} medication(s) from discharge note")
        return result(f"Parsed discharge summary for {draft['diagnosis']} ({len(draft['medications'])} reconciled medications, {len(draft['red_flags'])} red flags).", draft)

    # 6. Security Audit, Private Space, Reset, Navigation & Status
    if not is_question and re.search(r"\b(verify|check)\b.*\b(audit|chain|hash|tamper)\b", low):
        chain = db.verify_audit_chain()
        db.log_audit("ASSISTANT_SEC", "VERIFY_AUDIT_CHAIN", "audit_logs", client_ip, "VALID" if chain["valid"] else "TAMPERED")
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "security"})
        executed.append(f"Verified SHA-256 Audit Chain ({chain['checked_entries']} entries)")
        return result(
            f"SHA-256 Audit Chain Integrity: {'TAMPER-FREE VERIFIED' if chain['valid'] else 'ALERT — TAMPER DETECTED'} ({chain['checked_entries']} entries, Head: {str(chain.get('head_hash', ''))[:20]}...).",
            chain,
        )

    if not is_question and re.search(r"\bcreate\b.*\b(private space|family space|workspace)\b", low):
        name_m = re.search(r"\bfor\s+([A-Za-z ]{2,40})", raw, re.I)
        elder_name = name_m.group(1).strip() if name_m else ""
        code = f"FAM-{secrets.randbelow(9000) + 1000}"
        ws_db = get_database_for_space(code, db)
        if elder_name:
            ws_db.update_profile({"full_name": elder_name})
        ws_db.log_audit("ASSISTANT_ADMIN", "CREATE_PRIVATE_SPACE", code, client_ip, "OK")
        actions.append({"type": "switch_space", "space_id": code})
        executed.append(f"Created & switched to Private Workspace {code}")
        return result(f"Created isolated private workspace {code}{' for ' + elder_name if elder_name else ''} and switched to it!", {"workspace_id": code})

    if not is_question and re.search(r"\breset demo\b", low):
        db.reset_demo_data()
        refresh_needed = True
        executed.append("Reset demo workspace data")
        return result("Workspace demo data has been reset cleanly.")

    nav_map = [
        ("raksha", r"\b(open|go to|show|navigate)\b.*\b(raksha|scam|sos|first aid|blocklist)\b"),
        ("monitor", r"\b(open|go to|show|navigate)\b.*\b(monitor|telemetry|live)\b"),
        ("referral", r"\b(open|go to|show|navigate)\b.*\b(referral|hospital|beds|sbar|clinic|108)\b"),
        ("recovery", r"\b(open|go to|show|navigate)\b.*\b(recovery|meds|medication|discharge|tiers)\b"),
        ("emergency", r"\b(open|go to|show|navigate)\b.*\b(ice|fhir|medical id|emergency id)\b"),
        ("security", r"\b(open|go to|show|navigate)\b.*\b(security|waf|audit|vault|firewall)\b"),
        ("home", r"\b(open|go to|show|navigate)\b.*\b(home|dashboard|start)\b"),
    ]
    for mode, pat in nav_map:
        if re.search(pat, low):
            actions.append({"type": "navigate", "mode": mode})
            executed.append(f"Opened {APP_FEATURE_GUIDE[mode]['title']}")
            return result(f"Opened {APP_FEATURE_GUIDE[mode]['title']}. {APP_FEATURE_GUIDE[mode]['summary']}")

    if re.search(r"\b(status|summary|overview|what is going on|my profile|brief me|everything)\b", low) and "feature" not in low:
        return result(_build_status_brief(db, bundle))

    if re.search(r"\b(what can you do|all features|help|capabilities|how does this app work|features)\b", low):
        sections = "\n".join(f"• {v['title']}: {v['summary']}" for v in APP_FEATURE_GUIDE.values())
        return result(
            f"I am Raksha Mitra, your built-in assistant! I know every feature of RakshaCareLink, can search live internet knowledge, and can execute actions directly (scam/UPI/caller checks, Silent SOS, Safe-PIN & timers, hospital/bed matching, vitals logging, audit verification, language/voice switching):\n\n{sections}"
        )

    # 7. Combined App Feature Knowledge + Curated Domain Knowledge + Live Internet Knowledge
    app_hits = _match_app_knowledge(low)
    domain_hits = _match_curated_domain(low)
    web_info = fetch_internet_knowledge(raw) if allow_web else {"found": False}

    parts: list[str] = []
    if app_hits:
        for title, summ in app_hits:
            parts.append(f"[{title}] {summ}")
    if domain_hits:
        for title, desc in domain_hits:
            parts.append(f"[{title}] {desc}")
    if web_info.get("found"):
        parts.append(f"[Internet Reference — {web_info['title']} via {web_info['source']}] {web_info['summary']}")
        if web_info.get("url"):
            citations.append({"title": f"{web_info['title']} ({web_info['source']})", "url": web_info["url"]})
        executed.append(f"Searched live internet ({web_info['source']})")

    if not parts:
        # Check first-aid or helpline match
        if any(w in low for w in ("heart", "chest", "stroke", "bleed", "sugar", "hypo", "first aid")):
            for fa in OFFLINE_FIRST_AID:
                if any(tok in low for tok in fa["title"].lower().split()):
                    parts.append(f"[First-Aid: {fa['title']}] " + " ".join(fa["steps"]))
        if not parts:
            parts.append(
                "I can answer questions about any RakshaCareLink feature, look up medical/cybersecurity topics from the internet, or perform actions directly. "
                "Try asking: 'Summarize my workspace status', 'Check scam: ...', 'Send silent SOS', 'Find best hospital', 'Log BP 132/82 SpO2 97', or 'What is Clopidogrel?'"
            )

    draft_reply = "\n\n".join(parts)
    llm_polished = _optional_llm_synthesis(raw, draft_reply, web_info if web_info.get("found") else None, bundle)
    return result(llm_polished or draft_reply, {"web_hit": bool(web_info.get("found"))})
