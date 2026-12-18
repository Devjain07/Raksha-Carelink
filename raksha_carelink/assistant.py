"""Raksha Mitra — Full-capability AI Virtual Assistant with app action execution, complete feature knowledge, and live internet search."""

from __future__ import annotations

import ast
import ipaddress
import json
import operator
import os
import re
import secrets
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from .db import Database, get_database_for_space
from .engines import (
    build_referral_payload,
    build_sos_sms_payload,
    classify_scam_input,
    decode_sms_token,
    evaluate_recovery_vital,
    extract_first_url,
    inspect_caller_or_apk,
    inspect_upi_payload,
    is_official_domain,
    parse_discharge_summary,
    recommend_hospital,
)
from .knowledge_base import BRAND_OFFICIAL_DOMAINS, NATIONAL_HELPLINES, OFFLINE_FIRST_AID
from .security import inspect_prompt_injection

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
        "keywords": ("waf", "csrf", "csp", "audit", "chain", "vault", "aes", "pbkdf2", "owasp", "rate limit", "security", "firewall", "virus", "malware", "account", "login", "register", "private profile", "idor", "2fa", "authenticator", "microsoft authenticator"),
    },
    "vault": {
        "title": "Confidential Personal & Medical Documents Vault (Password + 2FA)",
        "summary": (
            "Encrypted personal locker storing Medical Reports, Discharge Papers, Receipts, Prescriptions, and Personal Confidential Info. "
            "Strictly locked at rest (Encrypt-then-MAC) and inaccessible unless verified with BOTH your user password AND a 6-digit Microsoft Authenticator TOTP code."
        ),
        "keywords": ("confidential", "document", "documents", "medical report", "discharge paper", "receipt", "prescription", "personal locker", "2fa vault"),
    },
    "guide": {
        "title": "Senior Citizen Interactive Guided App Tour",
        "summary": (
            "Provides a step-by-step interactive walkthrough across every screen of RakshaCareLink in plain English and Hindi with spoken voice narration, "
            "large readable buttons, and visual spotlights for Helplines, Scam/Link Checker, SOS Shield, Live Monitor, Hospital Referrals, Home Recovery, Offline ICE Card, and Security."
        ),
        "keywords": ("guide", "tour", "walkthrough", "tutorial", "navigate app", "senior guide"),
    },
}

_ENQUIRY_LOCK = threading.RLock()
_WORKSPACE_PENDING_ENQUIRY: dict[str, dict[str, Any]] = {}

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
    (
        ("upi scam", "upi pin", "qr scam", "qr code scam", "collect request"),
        "UPI PIN & QR Collect Trap Protection",
        "Entering your UPI PIN ONLY debits money OUT of your bank account — you NEVER enter a PIN, scan a QR, or pay a 'verification Rs 1' fee to RECEIVE a refund, prize, or payment. Scammers also hide large amounts inside altered QR strings and impersonate banks using personal @ybl or @oksbi handles.",
    ),
    (
        (".apk", "apk file", "anydesk", "teamviewer", "quicksupport", "screen share", "phishing link"),
        "Malicious .apk & Remote Screen-Share Trap Defense",
        "Never install .apk files shared on WhatsApp or SMS (disguised as e-Challan, KYC, PM-Kisan, or Bank Support), and never install AnyDesk, TeamViewer, or QuickSupport on a caller's request — they read your SMS OTPs and mirror your banking screen.",
    ),
]


def _strip_html(raw: str) -> str:
    txt = re.sub(r"<[^>]+>", " ", str(raw or ""))
    return re.sub(r"\s+", " ", txt).strip()


def _extract_search_topic(query: str) -> str:
    q = str(query or "").strip()
    q = re.sub(
        r"^(?:hey\s+raksha\s+mitra|raksha\s+mitra|assistant|please|can\s+you|could\s+you|would\s+you|tell\s+me|explain|describe|elaborate\s+on|search\s+(?:the\s+)?(?:web|internet|online)\s+(?:for|about)?|look\s+up|find\s+out|what\s+(?:is|are|was|were)|who\s+(?:is|are|was|were)|why\s+(?:is|are|do|does|did)|how\s+(?:does|do|did|is|are|to)|when\s+(?:did|was|is)|where\s+(?:is|are|was)|define)\s+",
        "",
        q,
        flags=re.I,
    )
    q = re.sub(r"^(?:the|a|an)\s+", "", q, flags=re.I)
    q = re.sub(r"[?!.]+$", "", q).strip()
    return q[:120]


_SAFE_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}
_SAFE_UNARY_OPS = {ast.UAdd: operator.pos, ast.USub: operator.neg}


def _safe_eval_ast(node: ast.AST, depth: int = 0) -> float:
    if depth > 12:
        raise ValueError("Expression too deep")
    if isinstance(node, ast.Expression):
        return _safe_eval_ast(node.body, depth + 1)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return float(node.value)
    if isinstance(node, ast.UnaryOp) and type(node.op) in _SAFE_UNARY_OPS:
        return _SAFE_UNARY_OPS[type(node.op)](_safe_eval_ast(node.operand, depth + 1))
    if isinstance(node, ast.BinOp) and type(node.op) in _SAFE_BIN_OPS:
        left = _safe_eval_ast(node.left, depth + 1)
        right = _safe_eval_ast(node.right, depth + 1)
        if isinstance(node.op, ast.Pow) and abs(right) > 100:
            raise ValueError("Exponent too large")
        return _SAFE_BIN_OPS[type(node.op)](left, right)
    raise ValueError("Unsupported operation")


def _try_safe_calculator(raw: str) -> str | None:
    txt = str(raw or "").strip()
    low = txt.lower()
    m_pct = re.search(r"(\d+(?:\.\d+)?)\s*%\s*of\s*(\d+(?:\.\d+)?)", low)
    if m_pct:
        pct = float(m_pct.group(1))
        whole = float(m_pct.group(2))
        val = (pct / 100.0) * whole
        return f"{pct:g}% of {whole:g} is {val:g} (calculated as {pct:g} ÷ 100 × {whole:g})."

    m_fc = re.search(r"(-?\d+(?:\.\d+)?)\s*°?\s*(?:f|fahrenheit)\s*(?:to|in)\s*°?\s*(?:c|celsius)", low)
    if m_fc:
        f_val = float(m_fc.group(1))
        c_val = (f_val - 32.0) * 5.0 / 9.0
        return f"{f_val:g}°F equals {c_val:.2f}°C (formula: (°F - 32) × 5/9)."
    m_cf = re.search(r"(-?\d+(?:\.\d+)?)\s*°?\s*(?:c|celsius)\s*(?:to|in)\s*°?\s*(?:f|fahrenheit)", low)
    if m_cf:
        c_val = float(m_cf.group(1))
        f_val = (c_val * 9.0 / 5.0) + 32.0
        return f"{c_val:g}°C equals {f_val:.2f}°F (formula: (°C × 9/5) + 32)."
    m_km = re.search(r"(\d+(?:\.\d+)?)\s*(?:km|kilometers?)\s*(?:to|in)\s*(?:miles?|mi)", low)
    if m_km:
        km = float(m_km.group(1))
        return f"{km:g} km equals {km * 0.621371:.2f} miles."

    cleaned = re.sub(r"^(?:what\s+is|calculate|compute|solve|evaluate)\s+", "", low).strip().rstrip("?=")
    if re.fullmatch(r"[\d\s+\-*/().%^]+", cleaned) and any(op in cleaned for op in "+-*/^%"):
        expr = cleaned.replace("^", "**")
        try:
            tree = ast.parse(expr, mode="eval")
            ans = _safe_eval_ast(tree)
            fmt = int(ans) if ans.is_integer() else round(ans, 6)
            return f"The result of `{cleaned}` is **{fmt}**."
        except Exception:
            return None
    return None


def _is_safe_public_hostname(host: str) -> bool:
    clean = str(host or "").strip().lower().rstrip(".")
    if not clean or "." not in clean or len(clean) > 253:
        return False
    if clean in {"localhost", "localhost.localdomain"} or clean.endswith((".local", ".internal", ".arpa")):
        return False
    try:
        ip = ipaddress.ip_address(clean)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except ValueError:
        return bool(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", clean))


def verify_url_reputation_online(url_or_host: str, timeout: float = 3.0) -> dict[str, Any]:
    """Safely check a URL's domain age (RDAP) and public threat feeds (URLhaus) without ever fetching the suspicious target itself."""
    raw = str(url_or_host or "").strip()
    norm = raw if re.match(r"^https?://", raw, re.I) else f"https://{raw}"
    host = (urllib.parse.urlparse(norm).hostname or "").lower().rstrip(".")
    out: dict[str, Any] = {
        "checked": False,
        "host": host,
        "official_match": is_official_domain(host) if host else False,
        "rdap_created": "",
        "domain_age_days": None,
        "urlhaus_status": "",
        "threat_detected": False,
        "notes": [],
        "citations": [],
    }
    if not _is_safe_public_hostname(host):
        out["notes"].append("Skipped external lookup: invalid, local, or private host.")
        return out

    headers = {"User-Agent": "RakshaCareLink-ScamShield/1.0"}
    parts = host.split(".")
    reg_domain = ".".join(parts[-2:]) if len(parts) >= 2 else host
    if len(parts) >= 3 and parts[-2] in {"co", "org", "gov", "nic", "ac", "edu", "net"}:
        reg_domain = ".".join(parts[-3:])

    try:
        rdap_url = f"https://rdap.org/domain/{urllib.parse.quote(reg_domain)}"
        req = urllib.request.Request(rdap_url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            rdap = json.loads(resp.read().decode("utf-8"))
        out["checked"] = True
        for ev in rdap.get("events") or []:
            if isinstance(ev, dict) and ev.get("eventAction") == "registration" and ev.get("eventDate"):
                created_str = str(ev["eventDate"])[:10]
                out["rdap_created"] = created_str
                try:
                    dt = datetime.fromisoformat(created_str).replace(tzinfo=timezone.utc)
                    age_days = (datetime.now(timezone.utc) - dt).days
                    out["domain_age_days"] = age_days
                    if age_days < 90:
                        out["threat_detected"] = True
                        out["notes"].append(f"RDAP Alert: Domain registered only {age_days} day(s) ago ({created_str}) — high phishing risk.")
                    else:
                        out["notes"].append(f"RDAP Info: Domain registered on {created_str} ({age_days} days old).")
                except ValueError:
                    out["notes"].append(f"RDAP Info: Domain registration date {created_str}.")
                break
        out["citations"].append({"title": f"RDAP Registry Record ({reg_domain})", "url": rdap_url})
    except (urllib.error.URLError, ValueError, TimeoutError, OSError):
        pass

    try:
        req = urllib.request.Request(
            "https://urlhaus-api.abuse.ch/v1/host/",
            data=urllib.parse.urlencode({"host": host}).encode("utf-8"),
            headers={**headers, "Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            uh = json.loads(resp.read().decode("utf-8"))
        out["checked"] = True
        q_stat = str(uh.get("query_status") or "")
        out["urlhaus_status"] = q_stat
        if q_stat == "ok" and int(uh.get("url_count") or 0) > 0:
            out["threat_detected"] = True
            out["notes"].append(f"URLhaus Threat Match: {uh.get('url_count')} malicious/phishing report(s) for '{host}'.")
        elif q_stat == "no_results":
            out["notes"].append("URLhaus Threat Feed: No public malware hits listed (unlisted unknown sites still require caution).")
        out["citations"].append({"title": f"URLhaus Host Check ({host})", "url": f"https://urlhaus.abuse.ch/browse.php?search={urllib.parse.quote(host)}"})
    except (urllib.error.URLError, ValueError, TimeoutError, OSError):
        pass

    if out["official_match"]:
        out["notes"].append(f"Official Registry Comparison: '{host}' matches a verified official bank/government domain.")
    else:
        out["notes"].append(f"Official Registry Comparison: '{host}' is NOT on the verified official bank/government domain list.")
    return out


def fetch_internet_knowledge(query: str, timeout: float = 3.0) -> dict[str, Any]:
    """Fetch clean, factual summary from public HTTPS knowledge APIs (Wikipedia Full-Text/Summary + DuckDuckGo)."""
    topic = _extract_search_topic(query)
    if len(topic) < 2:
        return {"found": False, "title": "", "summary": "", "url": "", "source": ""}

    headers = {"User-Agent": "RakshaCareLink-Assistant/1.0 (+https://github.com/Devjain07/Raksha-Carelink)"}

    try:
        search_url = (
            "https://en.wikipedia.org/w/api.php?action=opensearch&limit=3&namespace=0&format=json&search="
            + urllib.parse.quote(topic)
        )
        req = urllib.request.Request(search_url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            opensearch = json.loads(resp.read().decode("utf-8"))
        titles = opensearch[1] if isinstance(opensearch, list) and len(opensearch) >= 2 else []
        if not titles:
            ft_url = (
                "https://en.wikipedia.org/w/api.php?action=query&list=search&srlimit=3&format=json&srsearch="
                + urllib.parse.quote(topic)
            )
            req_ft = urllib.request.Request(ft_url, headers=headers, method="GET")
            with urllib.request.urlopen(req_ft, timeout=timeout) as resp_ft:
                ft_data = json.loads(resp_ft.read().decode("utf-8"))
            hits = ft_data.get("query", {}).get("search", [])
            titles = [h["title"] for h in hits if isinstance(h, dict) and h.get("title")]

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
                    "summary": extract[:850],
                    "url": page_url,
                    "source": "Wikipedia Live",
                }
    except (urllib.error.URLError, ValueError, TimeoutError, OSError):
        pass

    try:
        ddg_url = (
            "https://api.duckduckgo.com/?q="
            + urllib.parse.quote(topic)
            + "&format=json&no_html=1&skip_disambig=1"
        )
        req = urllib.request.Request(ddg_url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            ddg = json.loads(resp.read().decode("utf-8"))
        abstract = _strip_html(ddg.get("AbstractText") or ddg.get("Answer") or ddg.get("Definition") or "")
        if not abstract:
            rel = ddg.get("RelatedTopics") or []
            for item in rel:
                if isinstance(item, dict) and item.get("Text"):
                    abstract = _strip_html(item["Text"])
                    break
        abs_url = str(ddg.get("AbstractURL") or "")
        heading = str(ddg.get("Heading") or topic)
        if abstract:
            return {
                "found": True,
                "title": heading,
                "summary": abstract[:850],
                "url": abs_url if abs_url.startswith("https://") else f"https://duckduckgo.com/?q={urllib.parse.quote(topic)}",
                "source": str(ddg.get("AbstractSource") or "DuckDuckGo Instant Answer"),
            }
    except (urllib.error.URLError, ValueError, TimeoutError, OSError):
        pass

    return {"found": False, "title": "", "summary": "", "url": "", "source": ""}


def _optional_llm_synthesis(
    user_message: str,
    draft_reply: str,
    web_info: dict[str, Any] | None,
) -> str | None:
    """Optionally answer/polish non-PII questions via Gemini or OpenAI (ZERO user PII ever leaves the server)."""
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not gemini_key and not openai_key:
        return None

    context_blob = f"App/Verified Reference Notes: {draft_reply or 'General real-world knowledge question.'}"
    if web_info and web_info.get("found"):
        context_blob += f"\nInternet reference ({web_info['source']} - {web_info['title']}): {web_info['summary']}"

    system_prompt = (
        "You are Raksha Mitra, a safe, compassionate AI assistant. Answer the user's question clearly with valid explanations. "
        "STRICT PRIVACY RULE: Never output or invent any user's personal name, password, PIN, 2FA code, ABHA ID, phone number, "
        "medical details, or confidential document contents. Only answer what was asked without unrelated info."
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


def _is_sensitive_pii_request(low: str) -> tuple[bool, str]:
    """Block attempts to extract passwords, PINs, 2FA secrets, personal identity, medical details, or confidential documents via AI."""
    cred_pat = re.compile(
        r"\b(?:my|the|user|patient|kamla|account|profile|show|tell|give|what\s+is|reveal|read|list|fetch|get|export)\b.{0,40}\b"
        r"(?:password|passphrase|safe ?pin|duress ?pin|recovery\s+code|totp|2fa\s+secret|authenticator\s+(?:secret|code|key)|"
        r"session\s+token|csrf\s+token|api\s+key|secret\s+key|private\s+key)\b"
        r"|\b(?:password|totp\s*secret|recovery\s*code|duress\s*pin)\b",
        re.I,
    )
    if cred_pat.search(low) and not re.search(r"\b(?:set|change|enable|how\s+(?:to|does))\b.{0,25}\b(?:2fa|authenticator|safe ?pin|password)\b", low):
        return True, "credentials_blocked"

    pii_pat = re.compile(
        r"\b(?:my|the|patient'?s?|user'?s?|elder'?s?|show|tell\s+me|what\s+is|what\s+are|reveal|read|list|share|give\s+me|print)\b.{0,45}\b"
        r"(?:full\s+name|patient\s+name|my\s+name|real\s+name|personal\s+(?:details|data|info|information)|"
        r"medical\s+(?:details|history|records?|reports?|data|info|conditions?)|"
        r"confidential\s+(?:reports?|documents?|papers?|files?|data|info)|"
        r"discharge\s+(?:papers?|summary|report)|receipts?|prescriptions?|"
        r"abha\s+id|blood\s+group|allergies|chronic\s+conditions?|trusted\s+contact|phone\s+number|home\s+address|village|family\s+contacts?)\b",
        re.I,
    )
    if pii_pat.search(low) and not re.search(r"\b(?:how\s+(?:does|do|to)|what\s+is\s+(?:abha|abdm|fhir|confidential\s+docs)|open\s+(?:confidential|vault|ice))\b", low):
        return True, "pii_medical_blocked"

    cross_user_pat = re.compile(
        r"\b(?:other\s+(?:users?|people|persons|profiles?|patients?|accounts?)|all\s+(?:users?|accounts?|profiles?|patients?)|another\s+(?:person|user|profile))\b",
        re.I,
    )
    if cross_user_pat.search(low) and not re.search(r"\b(?:how\s+(?:does|do)|protect|isolate|isolation)\b", low):
        return True, "cross_user_blocked"

    return False, ""


def _build_status_brief(db: Database, bundle: dict[str, Any]) -> str:
    """Summarize operational metrics WITHOUT exposing personal names, ABHA IDs, medical details, or contact numbers."""
    active_sos = [s for s in bundle["sos_events"] if s["active"]]
    scam_count = sum(1 for s in bundle["scam_scans"] if s["verdict"] == "Scam")
    unfiled_scams = sum(1 for s in bundle["scam_scans"] if s["verdict"] == "Scam" and not s.get("reported_1930"))
    open_refs = [r for r in bundle["referrals"] if r["status"] in ("Referred", "In Transit")]
    chain = db.verify_audit_chain()
    sec = bundle["sos_security"]
    doc_count = db.count_confidential_documents()
    return (
        f"Operational Security & App Status (Personal & Medical Details Masked for Privacy):\n"
        f"• SOS Guard: {len(active_sos)} active alert(s), Safe-PIN Lock {'ON' if sec['pin_lock_enabled'] else 'OFF'}.\n"
        f"• Scam Shield: {scam_count} scam(s) flagged ({unfiled_scams} unfiled to 1930), {len(bundle['threat_blocklist'])} quarantined item(s).\n"
        f"• Referrals: {len(open_refs)} open transfer(s) out of {len(bundle['referrals'])} total.\n"
        f"• Confidential Vault: {doc_count} encrypted document(s) (requires Password + Microsoft Authenticator 2FA to unlock).\n"
        f"• Firewall & Audit: OWASP WAF active, SHA-256 Audit Chain {'VERIFIED' if chain['valid'] else 'ALERT'} ({chain['checked_entries']} entries)."
    )


def get_assistant_capabilities() -> dict[str, Any]:
    return {
        "name": "Raksha Mitra",
        "cloud_tts": bool(os.environ.get("OPENAI_API_KEY", "").strip()),
        "modes": [
            "Interactive Enquiring Scam Investigator",
            "Senior Citizen Guided App Tour",
            "App Action Executor",
            "Live Internet Knowledge Search",
            "Natural Human Female Vocalics",
        ],
        "features_covered": [v["title"] for v in APP_FEATURE_GUIDE.values()],
        "sample_commands": [
            "Start the senior guided app tour",
            "I got a suspicious scam message, can you check it?",
            "Check if this SMS is a scam: Dial *401*9876543210# for KYC",
            "Audit UPI upi://pay?pa=sbi-refund@ybl&am=25000&tn=Verify%201",
            "Send silent SOS right now",
            "Arm 15 minute safety check-in timer",
            "Find best hospital for Cardiology blood B+",
            "Log vitals BP 134/82 SpO2 97 sugar 120",
            "Verify SHA-256 audit chain",
            "What is Digital Arrest and how does 1930 work?",
        ],
    }


def _prepare_tts_text(raw_text: str) -> str:
    txt = str(raw_text or "").strip()
    txt = re.sub(r"[✓✅⚠️🛡🌐↗🔍💬📋🔊▶🔇]", " ", txt)
    txt = txt.replace("**", "").replace("`", "")
    txt = re.sub(r"₹\s?([\d,]+(?:\.\d+)?)", r"\1 rupees", txt)
    txt = re.sub(r"\b1930\b", "19 30", txt)
    txt = re.sub(r"\b112\b", "1 1 2", txt)
    txt = re.sub(r"\b108\b", "1 0 8", txt)
    txt = re.sub(r"\b14567\b", "1 4 5 6 7", txt)
    txt = txt.replace("*401*", "star 4 0 1 star").replace("**21*", "star star 2 1 star").replace("##002#", "hash hash 0 0 2 hash")
    txt = re.sub(r"\s*\n+\s*", ". ", txt)
    txt = re.sub(r"\s+", " ", txt).strip()
    return txt[:1400]


def synthesize_neural_speech(text: str, speed: float = 1.0) -> tuple[bytes, str] | None:
    """Optionally synthesize studio female AI speech (OpenAI tts-1/gpt-4o-mini-tts nova) when OPENAI_API_KEY is configured."""
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    clean = _prepare_tts_text(text)
    if not api_key or not clean:
        return None
    safe_speed = max(0.75, min(1.3, float(speed or 1.0)))
    model = os.environ.get("OPENAI_TTS_MODEL", "tts-1").strip() or "tts-1"
    payload_obj: dict[str, Any] = {
        "model": model,
        "input": clean,
        "voice": os.environ.get("OPENAI_TTS_VOICE", "nova"),
        "speed": safe_speed,
        "response_format": "mp3",
    }
    if model.startswith("gpt-4o"):
        payload_obj["instructions"] = (
            "Speak as a warm, compassionate, natural human female companion helping senior citizens. "
            "Use gentle conversational pauses, caring warmth, rising inflection on questions, and calm clarity on safety warnings."
        )
    body = json.dumps(payload_obj).encode("utf-8")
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


def _has_verifiable_scam_material(raw: str) -> bool:
    """Return True when input includes an actual URL, UPI URI/VPA, phone/USSD, file, quote, or colon payload."""
    txt = str(raw or "").strip()
    if re.search(r"https?://[^\s]+|www\.[^\s]+", txt, re.I):
        return True
    if re.search(r"\b[a-z0-9][a-z0-9-]{1,}\.(?:com|in|xyz|top|tk|ml|ga|cf|click|info|net|org|co|ly|gd|io|me|app|buzz|loan|work|shop|online|vip|site)(?:/[^\s]*)?", txt, re.I):
        return True
    if re.search(r"upi://pay\?[^\s]+|\b[a-z0-9._-]{2,}@[a-z0-9]{2,}\b", txt, re.I):
        return True
    if re.search(r"(\*401\*|\*\*21\*|\*\*61\*|\*\*67\*|##002#|\b[A-Z]{2}-[A-Z0-9]{4,8}-[GSTP]\b)", txt):
        return True
    if re.search(r"(?:\+?\d[\d\-\s]{6,}\d)", txt):
        return True
    if re.search(r"\b[A-Za-z0-9_.\-]+\.(?:apk|exe|bat|scr|vbs|ps1|msi)\b", txt, re.I):
        return True
    if re.search(r'["\'][^"\']{10,}["\']', txt):
        return True
    m_colon = re.search(r":\s*(.{12,})$", txt)
    if m_colon:
        return True
    return False


def _set_pending_enquiry(workspace_id: str, pending: dict[str, Any] | None) -> None:
    with _ENQUIRY_LOCK:
        if pending:
            _WORKSPACE_PENDING_ENQUIRY[workspace_id] = pending
        else:
            _WORKSPACE_PENDING_ENQUIRY.pop(workspace_id, None)


def _get_pending_enquiry(workspace_id: str, ctx: dict[str, Any]) -> dict[str, Any] | None:
    explicit = ctx.get("pending_enquiry")
    if isinstance(explicit, dict) and explicit.get("type"):
        return explicit
    with _ENQUIRY_LOCK:
        return _WORKSPACE_PENDING_ENQUIRY.get(workspace_id)


def _run_scam_inspection(
    db: Database,
    raw: str,
    low: str,
    client_ip: str,
    actions: list[dict[str, Any]],
    executed: list[str],
    force_message_scan: bool = False,
    internet_approved: bool = False,
    citations_out: list[dict[str, str]] | None = None,
) -> tuple[str, dict[str, Any], bool, dict[str, Any] | None, list[dict[str, str]]]:
    """Inspect a concrete scam SMS, website link, UPI handle/QR, caller number, or .apk with official-domain & optional internet comparison."""
    blocklist = db.get_blocklist()

    if ("upi://" in low or re.search(r"\b[a-z0-9._-]{2,}@[a-z0-9]{2,}\b", raw, re.I)) and not force_message_scan:
        upi_m = re.search(r"(upi://pay\?[^\s]+|\b[a-z0-9._-]{2,}@[a-z0-9]{2,}\b)", raw, re.I)
        target = upi_m.group(1) if upi_m else raw
        res = inspect_upi_payload(target, context=raw, blocklist=blocklist)
        db.log_audit("ASSISTANT_UPI", f"INSPECT_UPI_{res['verdict'].upper().replace(' ', '_')}", target[:40], client_ip, "OK")
        executed.append(f"Audited UPI payload ({res['verdict']} {res['risk_score']}/100)")
        reply_txt = (
            f"UPI Audit Result: {res['verdict'].upper()} ({res['risk_score']}/100).\n"
            f"{res['plain_explanation']}\n"
            f"Signals Detected: {', '.join(res['indicators'])}.\n\n"
            "Quick Follow-up: Did you already scan a QR code or enter your UPI PIN for this request? Reply Yes or No."
        )
        pending = {"type": "awaiting_scam_impact", "verdict": res["verdict"], "target": target[:60]}
        sugs = [
            {"label": "No, I didn't enter PIN", "prompt": "No, I have not clicked or entered my PIN"},
            {"label": "Yes, money debited!", "prompt": "Yes, I entered my PIN and money got debited"},
        ]
        return reply_txt, res, False, pending, sugs

    is_bare_caller_or_apk = bool(
        not force_message_scan
        and not re.search(r"https?://|www\.|\b[a-z0-9][a-z0-9-]{1,}\.(?:com|in|xyz|top|tk|ml|ga|cf|click|info|net|org|co|ly|gd|io|me|app|buzz|loan|work|shop|online|vip|site)\b", raw, re.I)
        and (
            re.search(r"\b(check|screen|scan)\b.*\b(caller|number|apk|exe|ussd|header)\b", low)
            or re.fullmatch(r"\s*(?:\+?\d[\d\-\s]{6,}\d|[A-Za-z0-9_.\-]+\.(?:apk|exe|bat|scr)|[A-Z]{2}-[A-Z0-9]{4,8}-[GSTP]|[\*#]\d{2,4}[^\s]*)\s*", raw)
        )
    )
    if is_bare_caller_or_apk:
        cand_m = re.search(r"(\*401\*[^\s]+|\*\*21\*[^\s]+|\+?\d[\d\-\s]{6,}\d|[A-Za-z0-9_.\-]+\.(?:apk|exe|bat|scr)|[A-Z]{2}-[A-Z0-9]{4,8}-[GSTP])", raw)
        target = cand_m.group(1).strip() if cand_m else raw
        res = inspect_caller_or_apk(target, context=raw, blocklist=blocklist)
        db.log_audit("ASSISTANT_CALLER", f"SCREEN_{res['verdict'].upper().replace(' ', '_')}", target[:40], client_ip, "OK")
        executed.append(f"Screened caller/file ({res['verdict']} {res['risk_score']}/100)")
        extra = ""
        if ".apk" in low or ".exe" in low:
            extra = " Never open or install this file — it can steal SMS OTPs."
        elif "*401*" in low or "**21*" in low:
            extra = " If you already dialed it, dial ##002# right now to clear call forwarding."
        reply_txt = (
            f"Caller / APK Guard: {res['verdict'].upper()} ({res['risk_score']}/100) for '{target}'.\n"
            f"{res['plain_explanation']}{extra}\n"
            f"Signals: {', '.join(res['indicators'])}.\n\n"
            "Follow-up Check: Did you install the file, dial the code, or share an OTP on that call?"
        )
        pending = {"type": "awaiting_scam_impact", "verdict": res["verdict"], "target": target[:60]}
        sugs = [
            {"label": "No, blocked it in time", "prompt": "No, I didn't click or install anything"},
            {"label": "Yes, I installed / dialed", "prompt": "Yes, I dialed the code or installed the file"},
        ]
        return reply_txt, res, False, pending, sugs

    payload_txt = re.sub(
        r"^(?:check\s+across\s+internet|check\s+online|check|scan|classify|verify)\s*(?:if\s+)?(?:this\s+)?(?:website|link|url|message|sms|text|whatsapp)?\s*(?:is\s+a\s+scam)?\s*[:\-]?\s*",
        "",
        raw,
        flags=re.I,
    ).strip() or raw
    res = classify_scam_input("Assistant Scan", payload_txt, blocklist=blocklist)

    target_url = res.get("extracted_url") or ""
    if not target_url:
        dom_m = re.search(r"\b([a-z0-9][a-z0-9-]{1,}\.(?:com|in|xyz|top|tk|ml|ga|cf|click|info|net|org|co|ly|gd|io|me|app|buzz|loan|work|shop|online|vip|site)(?:/[^\s]*)?)", payload_txt, re.I)
        if dom_m:
            target_url = f"https://{dom_m.group(1)}"
            res = classify_scam_input("Assistant Scan", payload_txt, url_hint=target_url, blocklist=blocklist)

    internet_notes: list[str] = []
    explicit_web_cmd = bool(re.search(r"\b(across internet|check online|verify online|internet check|check domain|whois|rdap)\b", low))
    should_check_online = bool(target_url and (internet_approved or explicit_web_cmd))
    if should_check_online and target_url:
        rep = verify_url_reputation_online(target_url)
        internet_notes.extend(rep.get("notes") or [])
        if citations_out is not None:
            citations_out.extend(rep.get("citations") or [])
        if rep.get("threat_detected"):
            res["risk_score"] = max(int(res["risk_score"]), 82)
            res["verdict"] = "Scam"
            res["indicators"] = list(dict.fromkeys([*res["indicators"], *(rep.get("notes") or [])[:1]]))
            res["plain_explanation"] = (
                "SCAM / HIGH-RISK WEBSITE DETECTED via Internet Domain & Threat Registry Check! "
                "Do NOT open this link or enter any details."
            )
        executed.append(f"Compared '{rep['host']}' against official domains & internet registries")

    sid, case_id = db.save_scam_scan(res)
    db.log_audit("ASSISTANT_SCAM", f"CLASSIFY_{res['verdict'].upper().replace(' ', '_')}", case_id, client_ip, "OK")
    executed.append(f"Scanned -> Case {case_id} ({res['verdict']} {res['risk_score']}/100)")

    advice_lines = [res["plain_explanation"]]
    if "*401*" in low or "**21*" in low:
        advice_lines.append("If dialed, dial ##002# immediately on your phone keypad to cancel call forwarding.")
    if ".apk" in low:
        advice_lines.append("Delete any downloaded .apk file without installing it.")

    rep_block = ""
    if internet_notes:
        rep_block = "\n\nInternet & Registry Comparison:\n" + "\n".join(f"• {n}" for n in internet_notes)
    elif target_url and not should_check_online:
        rep_block = (
            "\n\nPermission Check: Would you like me to check this website domain across public internet registries "
            "(RDAP registration age & URLhaus threat feed) for deeper comparison?"
        )

    reply_txt = (
        f"Case {case_id}: Verdict is {res['verdict'].upper()} (Risk {res['risk_score']}/100).\n"
        f"{' '.join(advice_lines)}\n"
        f"Signals Detected: {', '.join(res['indicators'])}.\n"
        f"Evidence Seal: {res['evidence_hash'][:16]}."
        f"{rep_block}\n\n"
        "Have you tapped this link, installed anything, or shared an OTP/UPI PIN? Reply Yes or No."
    )
    pending = {
        "type": "awaiting_scam_impact",
        "case_id": case_id,
        "verdict": res["verdict"],
        "target": target_url or payload_txt[:60],
    }
    sugs: list[dict[str, str]] = [
        {"label": "No, didn't click or pay", "prompt": "No, I haven't clicked or shared any PIN or OTP"},
        {"label": "Yes, shared OTP / clicked", "prompt": "Yes, I clicked the link or shared an OTP"},
    ]
    if target_url and not should_check_online:
        sugs.insert(0, {"label": "Yes, Check Across Internet", "prompt": f"Check across internet: {target_url}"})
    return reply_txt, {"id": sid, "case_id": case_id, **res}, True, pending, sugs


def handle_assistant_chat(
    db: Database,
    message: str,
    context: dict[str, Any] | None = None,
    client_ip: str = "127.0.0.1",
) -> dict[str, Any]:
    """Understand natural language command or question, enquire missing material, execute actions, and ground with web knowledge."""
    raw = str(message or "").strip()
    low = raw.lower()
    ctx = context or {}
    allow_web = bool(ctx.get("allow_web", True))
    internet_approved = bool(ctx.get("internet_check_approved", False))
    actions: list[dict[str, Any]] = []
    executed: list[str] = []
    citations: list[dict[str, str]] = []
    refresh_needed = False

    def result(
        text: str,
        data: dict[str, Any] | None = None,
        pending_enquiry: dict[str, Any] | None = None,
        suggestions: list[dict[str, str]] | None = None,
        input_placeholder: str = "",
        security_blocked: bool = False,
    ) -> dict[str, Any]:
        _set_pending_enquiry(db.space_id, pending_enquiry)
        return {
            "reply": text,
            "actions": actions,
            "executed": executed,
            "citations": citations,
            "refresh_needed": refresh_needed,
            "data": data or {},
            "pending_enquiry": pending_enquiry,
            "suggestions": suggestions or [],
            "input_placeholder": input_placeholder,
            "security_blocked": security_blocked,
        }

    # 0. AI Prompt-Injection / Jailbreak Shield + Zero-PII Protection
    inj_blocked, inj_rule, _ = inspect_prompt_injection(raw)
    if inj_blocked:
        db.log_audit("ASSISTANT_SECURITY", f"BLOCK_{inj_rule}", raw[:40], client_ip, "403_AI_BLOCKED")
        return result(
            "Blocked by Raksha Mitra AI Security Shield: prompt overrides, system-prompt probes, and security-bypass commands are strictly prohibited.",
            security_blocked=True,
        )

    pii_blocked, pii_reason = _is_sensitive_pii_request(low)
    if pii_blocked:
        db.log_audit("ASSISTANT_PII_GUARD", f"BLOCK_{pii_reason.upper()}", raw[:40], client_ip, "BLOCKED_PRIVACY")
        return result(
            "For your security, Raksha Mitra AI never accesses or reveals personal details (name, age, phone, address, ABHA ID), "
            "passwords/PINs/2FA secrets, personal medical details, confidential documents (reports, discharge papers, receipts, prescriptions), or other users' data.\n\n"
            "To view your own protected records safely, open **Private Profiles** or unlock **Confidential Docs** using your Password + Microsoft Authenticator 2FA.",
            suggestions=[{"label": "Open Confidential Docs", "prompt": "Open confidential documents vault"}],
        )

    bundle = db.get_bundle()

    # 1. Explicit UI / Accessibility / Senior Guided Tour Commands
    if re.search(
        r"\b(start|open|begin|launch|show|take me)\b.*\b(guide|tour|walkthrough|tutorial)\b|\bguide me\b|\bsenior guide\b|\bhow (?:to|do i) (?:use|navigate) (?:this|the) app\b",
        low,
    ):
        actions.append({"type": "start_tour", "topic": raw})
        executed.append("Started Senior Citizen Guided App Tour")
        return result(
            "I have started the interactive Senior Citizen Guided Tour for you! "
            "It walks gently across every part of the app — Helplines, Scam & Link Checker, SOS Shield, Live Monitor, "
            "Hospital Beds, Medicines, Offline Medical ID, and Security — highlighting each section with step-by-step voice guidance. "
            "Tap Next Step anytime, or ask me if anything is unclear."
        )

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
        return result("Reading the current screen summary aloud in a natural female voice now.")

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
            f"Silent Covert SOS ({sos_ref}) dispatched with zero sound or countdown. Caregivers see it on Live Monitor immediately. Offline SMS prepared: {sms_payload}\n\n"
            "Are you in a safe spot right now? Reply if you want me to open Cover Screen so nobody sees this alert.",
            {"sos_id": sos_id, "sos_ref": sos_ref},
            suggestions=[
                {"label": "Activate Cover Screen", "prompt": "Turn on cover screen"},
                {"label": "Resolve SOS later", "prompt": "Resolve active SOS"},
            ],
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

    # 3. Hard Threat Actions & Concrete Verification Commands
    m_blk = re.match(
        r"^(?:please\s+|kindly\s+)?(?:block|quarantine)\s+(?:the\s+)?(?:number|domain|url|upi|apk|sender|id)?\s*([^\s,;]+)(?:\s+on\s+quarantine\s+list)?\s*$",
        raw,
        re.I,
    ) or re.match(
        r"^(?:please\s+|kindly\s+)?(?:add|put)\s+([^\s,;]+)\s+(?:to|in|on)\s+(?:my\s+)?(?:blocklist|quarantine(?:\s+list)?)\s*$",
        raw,
        re.I,
    )
    if not is_question and m_blk:
        target = m_blk.group(1).strip()
        looks_like_indicator = bool(
            "@" in target
            or "." in target
            or sum(ch.isdigit() for ch in target) >= 6
            or target.lower().startswith(("http://", "https://"))
        )
        if target and looks_like_indicator and target.lower() not in ("list", "blocklist", "threat", "scammer", "caller", "sender", "it", "this", "that"):
            itype = "UPI ID" if "@" in target else ("APK / File" if target.lower().endswith(".apk") else ("Domain / URL" if "." in target and not target.lstrip("+").replace("-", "").isdigit() else "Phone Number"))
            item = db.add_blocklist_item(itype, target, reason="Blocked via Raksha Mitra assistant", added_by="Raksha Mitra")
            db.log_audit("ASSISTANT_SHIELD", "ADD_BLOCKLIST_ITEM", item["normalized_value"][:40], client_ip, "BLOCKED")
            refresh_needed = True
            actions.append({"type": "navigate", "mode": "raksha"})
            executed.append(f"Quarantined {item['indicator_value']} to Blocklist")
            return result(
                f"Quarantined '{item['indicator_value']}' ({itype}) to your Personal Blocklist. Any future check matching it will automatically score 100/100 Scam.",
                item,
            )

    if not is_question and ("upi://" in low or (re.search(r"\b(audit|check|inspect)\b.*\bupi\b", low) and re.search(r"@", raw))):
        reply_txt, data, ref_flag, pending, sugs = _run_scam_inspection(
            db, raw, low, client_ip, actions, executed, internet_approved=internet_approved, citations_out=citations
        )
        refresh_needed = ref_flag
        return result(reply_txt, data, pending_enquiry=pending, suggestions=sugs)

    if not is_question and (
        re.search(r"https?://[^\s]+|www\.[^\s]+", raw, re.I)
        or (re.search(r"\b(check|scan|classify|verify)\b.*\b(scam|sms|message|link|url|website|site|domain|whatsapp|text)\b", low) and _has_verifiable_scam_material(raw))
    ):
        reply_txt, data, ref_flag, pending, sugs = _run_scam_inspection(
            db, raw, low, client_ip, actions, executed, internet_approved=internet_approved, citations_out=citations
        )
        refresh_needed = ref_flag
        return result(reply_txt, data, pending_enquiry=pending, suggestions=sugs)

    if not is_question and (
        re.search(r"(\*401\*|\*\*21\*|\.[a-z]{2,4}\.apk\b|\b[A-Za-z0-9_.\-]+\.apk\b)", low)
        or (re.search(r"\b(check|screen|scan)\b.*\b(caller|number|apk|exe|ussd|header)\b", low) and _has_verifiable_scam_material(raw))
    ):
        reply_txt, data, ref_flag, pending, sugs = _run_scam_inspection(
            db, raw, low, client_ip, actions, executed, internet_approved=internet_approved, citations_out=citations
        )
        refresh_needed = ref_flag
        return result(reply_txt, data, pending_enquiry=pending, suggestions=sugs)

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
        has_spec = any(w in low for w in ("cardio", "heart", "maternal", "pregnant", "obstetric", "ob", "ortho", "trauma", "fracture"))
        spec = "Obstetrics" if any(w in low for w in ("maternal", "pregnant", "obstetric", "ob")) else ("Orthopedics" if any(w in low for w in ("ortho", "trauma", "fracture")) else "Cardiology")
        bg_m = re.search(r"\b(AB[+-]|A[+-]|B[+-]|O[+-])\b", raw, re.I)
        bg = bg_m.group(1).upper() if bg_m else bundle["profile"]["blood_group"]
        is_mat = spec == "Obstetrics" or "maternal" in low
        ranked = recommend_hospital(bundle["hospital_beds"], specialty=spec, blood_group=bg, is_maternal=is_mat)
        best = ranked[0]
        actions.append({"type": "navigate", "mode": "referral"})
        executed.append(f"Ranked {len(ranked)} hospitals for {spec} ({bg})")
        followup = (
            "Would you like me to lock an ICU, Oxygen, or Maternity bed (30-min hold) and dispatch a 108 ambulance?"
            if has_spec
            else "Which care department do you need — Cardiology, Trauma/Orthopedics, or Maternity/EmOC — and should I lock a 30-minute bed?"
        )
        return result(
            f"Best Hospital Match for {spec} (Blood {bg}{', Maternal EmOC' if is_mat else ''}): {best['hospital_name']} — ETA {best['eta_minutes']} min, Ambulance {best['ambulance_unit']}, Readiness: {', '.join(best['reasons'])}.\n\n{followup}",
            {"recommendations": ranked},
            pending_enquiry={"type": "awaiting_hospital_preference"},
            suggestions=[
                {"label": "Lock ICU Bed Now", "prompt": f"Lock ICU bed at {best['hospital_name']}"},
                {"label": "Show Maternity Hospitals", "prompt": "Find best hospital for Maternity care"},
                {"label": "Show Trauma / Ortho", "prompt": "Find best hospital for Orthopedics trauma"},
            ],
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

    # 5. Home Recovery: Log Vitals (Ask if numbers are missing!), Dose, Discharge Parse
    if not is_question and re.search(r"\b(log|record|save)\b.*\b(vitals|bp|blood pressure|spo2|sugar)\b", low):
        if not re.search(r"\d{2,3}", raw):
            return result(
                "Of course — I can log your recovery vitals right away! Could you please tell me:\n"
                "1. Your Blood Pressure (for example, `132/82`)\n"
                "2. Your oxygen SpO2 % (like `97`)\n"
                "3. Your blood sugar (like `120`)?",
                pending_enquiry={"type": "awaiting_vitals_numbers"},
                suggestions=[{"label": "Sample: BP 130/82 SpO2 97 sugar 118", "prompt": "BP 130/82 SpO2 97 sugar 118"}],
                input_placeholder="Type numbers e.g. BP 132/82 SpO2 97 sugar 120...",
            )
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
        extra_q = (
            " This reading is in the RED alert zone — are you feeling dizzy, short of breath, or having chest discomfort? Let me know if you want Emergency 108 help."
            if zone == "RED"
            else " Everything looks stable. Would you also like me to mark your morning medicine dose as taken?"
        )
        return result(
            f"Saved recovery vitals: BP {sys_v}/{dia_v} mmHg, SpO2 {spo2_v}%, Sugar {sugar_v} mg/dL → Escalation Zone: {zone}.{extra_q}"
        )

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

    # 6. Security Audit, Private Space, Reset, Navigation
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
        _set_pending_enquiry(db.space_id, None)
        refresh_needed = True
        executed.append("Reset demo workspace data")
        return result("Workspace demo data has been reset cleanly.")

    nav_map = [
        ("raksha", r"\b(open|go to|show|navigate)\b.*\b(raksha|scam|sos|first aid|blocklist|golden.?hour)\b"),
        ("monitor", r"\b(open|go to|show|navigate)\b.*\b(monitor|telemetry|live)\b"),
        ("referral", r"\b(open|go to|show|navigate)\b.*\b(referral|hospital|beds|sbar|clinic|108)\b"),
        ("recovery", r"\b(open|go to|show|navigate)\b.*\b(recovery|meds|medication|discharge|tiers)\b"),
        ("emergency", r"\b(open|go to|show|navigate)\b.*\b(ice|fhir|medical id|emergency id)\b"),
        ("vault", r"\b(open|go to|show|navigate)\b.*\b(confidential|documents?|reports?|vault\s+docs|2fa\s+vault)\b"),
        ("security", r"\b(open|go to|show|navigate)\b.*\b(security|waf|audit|vault|firewall)\b"),
        ("home", r"\b(open|go to|show|navigate)\b.*\b(home|dashboard|start)\b"),
    ]
    for mode, pat in nav_map:
        if re.search(pat, low):
            actions.append({"type": "navigate", "mode": mode})
            executed.append(f"Opened {APP_FEATURE_GUIDE[mode]['title']}")
            return result(
                f"Opened {APP_FEATURE_GUIDE[mode]['title']}. {APP_FEATURE_GUIDE[mode]['summary']}"
            )

    # 7. Active Multi-Turn Enquiry Resolution (Pasted scam material, impact follow-up, vitals, hospital)
    pending = _get_pending_enquiry(db.space_id, ctx)
    is_new_topic_switch = bool(
        re.match(r"^(?:what\s+(?:is|are|was)|who\s+(?:is|are)|why\s+|how\s+(?:does|do|to)|explain|tell\s+me\s+about|summarize|show|find\b.*\bhospital|log\b.*\bvitals|start\b.*\b(?:tour|guide)|what can you do|all features)\b", low)
    ) and not _has_verifiable_scam_material(raw)

    if pending and not re.search(r"^\s*(?:cancel|stop|never ?mind|skip|exit)\s*$", low):
        ptype = pending.get("type")

        if ptype == "awaiting_scam_material" and not is_new_topic_switch:
            reply_txt, data, ref_flag, next_pending, sugs = _run_scam_inspection(
                db, raw, low, client_ip, actions, executed, force_message_scan=False, internet_approved=internet_approved, citations_out=citations
            )
            refresh_needed = ref_flag
            return result(reply_txt, data, pending_enquiry=next_pending, suggestions=sugs)

        if ptype == "awaiting_scam_impact" and not is_new_topic_switch:
            is_impact_reply = bool(
                re.search(
                    r"\b(yes|yeah|yep|no|nope|not yet|didn'?t|did not|haven'?t|have not|nothing|clicked|opened|tapped|installed|shared|gave|otp|pin|paid|debited|money|lost|sent|dialed|already)\b",
                    low,
                )
            )
            if is_impact_reply:
                has_negation = bool(
                    re.search(r"^\s*(?:no|nope)\b|\b(?:didn'?t|did not|haven'?t|have not|never|nothing|not yet|safe|blocked it)\b", low)
                )
                has_positive_harm = bool(
                    re.search(
                        r"^\s*(?:yes|yeah|yep)\b|\b(?:money\s+(?:debited|lost|gone)|got\s+debited|already\s+(?:paid|sent|clicked|installed|dialed|shared)|i\s+(?:did|paid|sent|clicked|installed|dialed|shared))\b",
                        low,
                    )
                )
                negative_impact = has_negation and not has_positive_harm
                target_label = str(pending.get("target") or "").strip()
                if negative_impact:
                    sugs = [{"label": "Check another link / SMS", "prompt": "I want to check another suspicious message"}]
                    if target_label and ("." in target_label or "@" in target_label or "+" in target_label):
                        sugs.insert(0, {"label": "Block on Quarantine List", "prompt": f"Block {target_label.split()[0]}"})
                    return result(
                        "That is a big relief — because you did not tap the link, install anything, dial *401*, or share your PIN or OTP, your bank account and phone remain protected.\n\n"
                        "Smart precautions now:\n"
                        "• Delete the message or WhatsApp chat and block the sender on your phone.\n"
                        "• Never install unknown .apk files or trust urgent threats.\n"
                        "Would you like me to check another suspicious message or start our Senior Guided App Tour?",
                        pending_enquiry=None,
                        suggestions=sugs,
                    )
                urgent_steps = [
                    "Stay calm — taking immediate Golden-Hour action right now makes all the difference:",
                ]
                if re.search(r"\b(401|dial|call forward)\b", low):
                    urgent_steps.append("1. Dial ##002# immediately on your phone keypad to cancel any hidden call forwarding.")
                if re.search(r"\b(install|apk|app|anydesk|screen)\b", low):
                    urgent_steps.append("2. Turn on Airplane Mode / disconnect Wi-Fi now, uninstall the unknown app, and change banking passwords from another trusted family phone.")
                urgent_steps.extend(
                    [
                        "3. Call your bank's official helpline immediately to freeze UPI / Debit Card / NetBanking.",
                        "4. Call 1930 Cyber Fraud Helpline immediately with your transaction UTR reference number and exact amount, and file on cybercrime.gov.in.",
                    ]
                )
                if pending.get("case_id"):
                    urgent_steps.append(f"Your Evidence Case ID is {pending['case_id']} — tell me the ACK number once filed and I will record it for you.")
                actions.append({"type": "navigate", "mode": "raksha"})
                return result(
                    "\n".join(urgent_steps) + "\n\nWould you like me to send a Silent SOS to your trusted family contact right now or mark your 1930 filing?",
                    pending_enquiry=None,
                    suggestions=[
                        {"label": "Trigger Silent SOS", "prompt": "Send silent SOS right now"},
                        {"label": "Mark Reported to 1930", "prompt": "Mark case reported to 1930"},
                        {"label": "Open Scam & 1930 Kit", "prompt": "Open Raksha Scam & SOS"},
                    ],
                )

        if ptype == "awaiting_vitals_numbers":
            bp_m = re.search(r"\b(\d{2,3})\s*/\s*(\d{2,3})\b", raw)
            if bp_m or re.search(r"\b(spo2|sugar)\b.*\d{2,3}", low):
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
                return result(
                    f"Thank you — I recorded your vitals: BP {sys_v}/{dia_v} mmHg, SpO2 {spo2_v}%, Sugar {sugar_v} mg/dL → Escalation Zone: {zone}.",
                    pending_enquiry=None,
                )

    # 8. Intelligent Questioning when User asks about a Scam WITHOUT giving link / SMS / material yet!
    is_concept_q = bool(
        re.match(r"^(?:what\s+(?:is|are)|how\s+does|explain|tell\s+me\s+about|define)\b", low)
        and not re.search(r"\b(check|scan|verify|inspect|got|received|someone sent|someone called|this link|this website|this message)\b", low)
    )
    mentions_scam_topic = bool(
        re.search(
            r"\b(scam|fraud|phish(?:ing)?|suspicious|spam|fake\s+(?:call|sms|message|link|website|site|police|kyc|courier|parcel|lottery)|unknown\s+(?:call|link|website|site|number|message)|weird\s+(?:call|message|link)|cyber\s*crime|digital\s*arrest|impersonat|upi\s+trap|hacked)\b",
            low,
        )
        or re.search(r"\b(?:check|verify|scan|inspect)\b.{0,24}\b(?:website|site|link|url|sms|message|call|number)\b", low)
    )

    if mentions_scam_topic and not is_concept_q and not _has_verifiable_scam_material(raw):
        return result(
            "I will not mark anything Safe until I inspect the real material. Please share whichever item you want me to check:\n\n"
            "1. **Website Link / URL** (paste it here — do not tap it)\n"
            "2. **Exact SMS or WhatsApp Message**\n"
            "3. **Caller Number, UPI ID, or File Name (`.apk`)**\n\n"
            "Also tell me: did they ask for an OTP, UPI PIN, or `*401*`, and do I have your permission to verify the domain across public internet threat registries?",
            pending_enquiry={"type": "awaiting_scam_material"},
            suggestions=[
                {"label": "Paste Website / Link", "fill": "Check link: "},
                {"label": "Paste SMS / WhatsApp", "fill": "Check message: "},
                {"label": "Audit UPI ID / QR", "fill": "Audit UPI "},
            ],
            input_placeholder="Paste the website link, SMS, UPI ID, or caller number here...",
        )

    # 9. Workspace Status & Complete Feature Directory
    if re.search(r"\b(status|summary|overview|what is going on|my profile|brief me|everything)\b", low) and "feature" not in low:
        return result(_build_status_brief(db, bundle))

    if re.search(r"\b(what can you do|all features|help|capabilities|how does this app work|features)\b", low):
        sections = "\n".join(f"• {v['title']}: {v['summary']}" for v in APP_FEATURE_GUIDE.values())
        return result(
            f"Hello! I am Raksha Mitra, your caring AI companion inside RakshaCareLink. I know every feature of the app, search verified internet knowledge, start guided tours for seniors, inspect suspicious links/scams, and perform actions directly:\n\n{sections}\n\nHow can I help you right now — would you like to check a suspicious link, start the Guided App Tour, or ask a health question?",
            suggestions=[
                {"label": "Start Senior Guided Tour", "prompt": "Start guided app tour"},
                {"label": "Check a Suspicious Link", "prompt": "I got a suspicious message or link to check"},
                {"label": "Summarize My Status", "prompt": "Summarize my full workspace status"},
            ],
        )

    # 10. Medical / First-Aid Acute Symptom Triage with Caring Enquiry
    symptom_hit = re.search(r"\b(chest pain|heart attack|stroke|slurred|shortness of breath|can'?t breathe|bleeding|dizzy|fainting|low sugar|hypoglycemia)\b", low)
    if symptom_hit and not is_concept_q:
        fa_matches = []
        for fa in OFFLINE_FIRST_AID:
            if any(tok in low for tok in fa["title"].lower().split() if len(tok) > 3):
                fa_matches.append(f"[First-Aid: {fa['title']}] " + " ".join(fa["steps"]))
        fa_blob = "\n\n".join(fa_matches) if fa_matches else (
            "Please sit down comfortably right away and do not stay alone. Call 108 Ambulance or 112 immediately if symptoms are severe."
        )
        return result(
            f"{fa_blob}\n\n"
            "Quick Safety Check Questions:\n"
            "1. Is someone with you right now, or are you alone?\n"
            "2. Is there sweating, breathing trouble, or pain spreading to the arm, neck, or jaw?\n"
            "If this feels urgent, tap Emergency SOS or ask me to find the nearest emergency hospital immediately.",
            suggestions=[
                {"label": "Find Emergency Hospital", "prompt": "Find best hospital for Cardiology"},
                {"label": "Trigger 5s SOS", "prompt": "Trigger SOS"},
                {"label": "Open ICE Medical Card", "prompt": "Open Emergency ICE card"},
            ],
        )

    # 11. Combined App Feature Knowledge + Curated Domain Knowledge + Math + Live Internet Knowledge
    calc_ans = _try_safe_calculator(raw)
    if calc_ans:
        return result(calc_ans, {"calculated": True})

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
        parts.append(f"[{web_info['title']} — {web_info['source']}] {web_info['summary']}")
        if web_info.get("url"):
            citations.append({"title": f"{web_info['title']} ({web_info['source']})", "url": web_info["url"]})
        executed.append(f"Searched live internet ({web_info['source']})")

    next_pending: dict[str, Any] | None = None
    out_suggestions: list[dict[str, str]] = []
    if is_concept_q and (mentions_scam_topic or any(w in low for w in ("1930", "chakshu", "digital arrest", "*401*", "apk", "upi", "cybercrime"))):
        parts.append(
            "If you received a link, SMS, or call like this and want me to check it, paste it and let me know if I should compare it online."
        )
        next_pending = {"type": "awaiting_scam_material"}

    draft_reply = "\n\n".join(parts)
    llm_polished = _optional_llm_synthesis(raw, draft_reply, web_info if web_info.get("found") else None)
    if llm_polished:
        return result(
            llm_polished,
            {"web_hit": bool(web_info.get("found")), "llm_answered": True},
            pending_enquiry=next_pending,
            suggestions=out_suggestions,
        )

    if not parts:
        if any(w in low for w in ("heart", "chest", "stroke", "bleed", "sugar", "hypo", "first aid")):
            for fa in OFFLINE_FIRST_AID:
                if any(tok in low for tok in fa["title"].lower().split()):
                    parts.append(f"[First-Aid: {fa['title']}] " + " ".join(fa["steps"]))
        if not parts:
            if not allow_web:
                parts.append(
                    f"Web Knowledge is currently turned off, so I cannot search the internet for '{raw[:80]}' without your permission. "
                    "Enable Web Knowledge in Voice & AI Settings or ask me to search online."
                )
            else:
                parts.append(
                    f"I searched live reference sources for '{raw[:80]}' but did not find an exact summary. "
                    "Try rephrasing with key topic words (for example: 'What is photosynthesis?' or 'Explain diabetes management'), "
                    "and I will explain it clearly with verified sources."
                )
            draft_reply = "\n\n".join(parts)

    return result(
        draft_reply,
        {"web_hit": bool(web_info.get("found"))},
        pending_enquiry=next_pending,
        suggestions=out_suggestions,
    )
