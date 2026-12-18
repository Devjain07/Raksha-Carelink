"""Raksha Mitra — Professional Grounded AI Assistant (2026 Web-Grounded LLMs + Parallel World Search + App Actions + Neural TTS)."""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from .db import Database, get_database_for_space
from .engines import (
    build_sos_sms_payload,
    classify_scam_input,
    decode_sms_token,
    evaluate_recovery_vital,
    inspect_caller_or_apk,
    inspect_upi_payload,
    parse_discharge_summary,
    recommend_hospital,
)
from .knowledge_base import OFFLINE_FIRST_AID
from .world_knowledge import (
    get_knowledge_provider_status,
    redact_sensitive_ids_for_external,
    search_world_knowledge,
)

APP_FEATURE_GUIDE: dict[str, dict[str, Any]] = {
    "home": {
        "title": "Home Dashboard, Guided Tour & Accessibility",
        "summary": (
            "Shows closed-loop referral metrics, overdue transit watch, flagged scam count, adherence ring, "
            "and 1-tap national emergency helplines (112 Universal, 108 Ambulance, 1930 Cyber Fraud, 14567 Elder Line, 181 Women, 1098 Childline). "
            "Header controls provide Guide Tour, English/Hindi switching, A+ text, High Contrast, Read Aloud, Patient Setup, and Family Workspaces."
        ),
        "keywords": ("home", "helpline", "112", "108", "14567", "181", "1098", "accessibility", "contrast", "font", "workspace", "space", "tour", "guide"),
    },
    "monitor": {
        "title": "Live Multi-Phone Monitor & Telemetry",
        "summary": (
            "Syncs every 5 seconds with BroadcastChannel and optional Upstash Redis cross-phone persistence. Tracks live battery, GPS, "
            "network type, 30s Auto-Beacon heartbeats, alert chimes, Duress PIN alerts, armed Safety Timers, and open hospital corridors."
        ),
        "keywords": ("monitor", "telemetry", "heartbeat", "battery", "gps", "beacon", "chime", "upstash", "redis", "sync"),
    },
    "raksha": {
        "title": "Raksha Scam Shield & Offline SOS",
        "summary": (
            "3-tier Scam Classifier (RKS-* cases, SHA-256 evidence seals, 1930/Chakshu dossiers, 24h Family Safe-Hold), "
            "UPI QR & Handle Auditor, Caller/USSD (*401*/**21* + ##002# reset)/TRAI SMS Header/Anti-APK Guard, Personal Blocklist, "
            "5s SOS Countdown, Silent Covert SOS, Cover Screen decoy, Distress Siren, PBKDF2 Safe-PIN & Duress PIN Vault, "
            "Medical Redaction, Dead-Man Check-In Timer, Golden-Hour Checklist, Scam Quiz, and Offline First-Aid."
        ),
        "keywords": ("scam", "sos", "duress", "pin", "dead-man", "deadman", "check-in", "upi", "ussd", "401", "apk", "blocklist", "quarantine", "1930", "chakshu", "siren", "cover", "first aid", "first-aid", "quiz"),
    },
    "referral": {
        "title": "Clinic → Hospital SBAR Referrals & 108 Bed Lock",
        "summary": (
            "Creates Rural PHC SBAR referrals (RCL-*) with MEWS acuity, Maternal-Trauma alerts, Smart Hospital Recommender "
            "(blood stock, EmOC/OT, beds, ETA), 30-minute bed lock + 108 ambulance dispatch, offline 2G SMS/QR tokens, and ACK/NACK accountability."
        ),
        "keywords": ("referral", "sbar", "mews", "hospital", "bed", "108", "ambulance", "maternal", "emoc", "nack", "ack", "blood bank", "sms token"),
    },
    "recovery": {
        "title": "Home Recovery, Med Reconciliation & Caregiver Tiers",
        "summary": (
            "Parses hospital discharge summaries highlighting Added, Changed, Continued, and Discontinued medications. "
            "Tracks adherence zone (GREEN/YELLOW/RED), longitudinal vitals (BP/SpO2/sugar), and Tier 1/2/3 caregiver permissions."
        ),
        "keywords": ("recovery", "discharge", "medication", "dose", "adherence", "vitals", "tier", "rbac", "caregiver"),
    },
    "emergency": {
        "title": "Offline ICE Medical Card & HL7 FHIR R4",
        "summary": (
            "Printable ABDM-compatible Emergency Medical ID showing ABHA ID, blood group, severe allergies, chronic conditions, trusted contacts, "
            "Offline ICE QR, and HL7 FHIR R4 JSON bundles for EHR integration."
        ),
        "keywords": ("ice", "fhir", "abha", "abdm", "medical id", "ehr", "allergy", "qr", "print"),
    },
    "security": {
        "title": "OWASP WAF, Private User Isolation & Zero-Knowledge Vault",
        "summary": (
            "11-category WAF & Anti-Malware Shield, adaptive IP quarantine, PBKDF2-SHA256 private profiles with HttpOnly HMAC sessions and Anti-IDOR isolation, "
            "HMAC CSRF, CSP/HSTS, SHA-256 chained audit logs, and client-side AES-256-GCM Zero-Knowledge Vault."
        ),
        "keywords": ("waf", "csrf", "csp", "audit", "chain", "vault", "aes", "pbkdf2", "owasp", "rate limit", "security", "firewall", "virus", "malware", "idor"),
    },
}

SCAM_CATEGORY_HINTS: list[tuple[str, tuple[str, ...], str, str]] = [
    (
        "digital_arrest",
        ("digital arrest", "cbi", "ncb", "police video", "customs", "warrant", "drugs parcel", "arrest"),
        "Law enforcement agencies (CBI, Police, Customs, NCB, RBI) do not conduct 'Digital Arrests' over video calls or ask for 'verification deposits' or secrecy from family.",
        "पुलिस, CBI, कस्टम या RBI वीडियो कॉल पर 'डिजिटल अरेस्ट' नहीं करते और न ही परिवार से छुपाने या पैसे भेजने को कहते हैं।",
    ),
    (
        "upi_qr",
        ("upi", "qr", "collect", "cashback", "refund", "gpay", "phonepe", "paytm"),
        "You do not need to enter your UPI PIN to receive money, refunds, or cashback — entering a PIN sends money out.",
        "पैसे, रिफंड या कैशबैक पाने के लिए UPI PIN नहीं डालना पड़ता — PIN डालने से पैसे आपके खाते से कटते हैं।",
    ),
    (
        "apk_file",
        ("apk", "challan", "rto", "wedding", "invite", "app download", "install app", "anydesk", "teamviewer", "rustdesk", "screen share"),
        "Unverified `.apk` files (like fake e-Challan or wedding invites) and remote-access apps like AnyDesk can steal SMS OTPs and hijack banking apps.",
        "अज्ञात `.apk` फ़ाइलें और AnyDesk जैसे रिमोट ऐप आपके SMS OTP चुराकर बैंक ऐप का गलत इस्तेमाल कर सकते हैं।",
    ),
    (
        "call_forward",
        ("401", "21*", "call forward", "divert", "002#", "sim block"),
        "Dialing USSD codes like *401* or **21* can divert your incoming calls and bank OTPs to a scammer. Dial ##002# to clear all call forwarding.",
        "*401* या **21* डायल करने से आपकी कॉल्स और बैंक OTP दूसरे नंबर पर फ़ॉरवर्ड हो सकते हैं। हटाने के लिए ##002# डायल करें।",
    ),
    (
        "utility_kyc",
        ("electricity", "bijli", "power cut", "kyc", "pan card", "aadhaar", "abha", "bank block", "account freeze", "pension", "jeevan pramaan"),
        "Legitimate banks, power boards, ABHA, and pension offices generally do not threaten same-day disconnection over WhatsApp links or ask for OTPs/PINs.",
        "असली बैंक, बिजली विभाग, ABHA या पेंशन कार्यालय व्हाट्सएप लिंक से तुरंत सेवा बंद करने की धमकी नहीं देते और न ही OTP/PIN माँगते हैं।",
    ),
    (
        "voice_clone",
        ("voice clone", "relative", "accident", "hospital money", "friend number", "son called", "daughter called", "lost phone", "deepfake"),
        "AI voice-clone scammers mimic a loved one from an unknown number during a fake emergency. Hang up and call their saved number directly.",
        "AI आवाज़ क्लोन करके ठग नए नंबर से रिश्तेदार बनकर पैसे माँगते हैं। पहले फ़ोन काटें और उनके सेव किए हुए नंबर पर खुद कॉल करके पुष्टि करें।",
    ),
    (
        "task_invest",
        ("telegram", "youtube like", "part time", "task", "double money", "trading group", "ipo", "stock tip", "lottery", "prize"),
        "Prepaid Telegram tasks, unsolicited WhatsApp stock groups, and lottery messages often start with small payouts before demanding large deposits.",
        "टेलीग्राम टास्क, अनजान व्हाट्सएप शेयर ग्रुप और लॉटरी मैसेज अक्सर पहले छोटा लालच देकर बाद में बड़ी रकम ठग लेते हैं।",
    ),
    (
        "courier",
        ("fedex", "dhl", "blue dart", "courier", "parcel", "package stuck", "delivery"),
        "Fake courier calls claim an illegal parcel is tied to your identity to scare you into transferring money or staying isolated on video.",
        "नकली कूरियर कॉल में अवैध पार्सल होने का डर दिखाकर पैसे वसूले जाते हैं या वीडियो कॉल पर रोका जाता है।",
    ),
]

CURATED_DOMAIN_KNOWLEDGE: list[tuple[tuple[str, ...], str, str]] = [
    (
        ("digital arrest", "cbi call", "customs scam", "parcel scam"),
        "Digital Arrest Scam Prevention",
        "Indian agencies (CBI, Police, NCB, Customs, RBI) do not conduct arrests or collect verification deposits via video call. Disconnect immediately, use Silent SOS or Duress PIN if pressured, and call 1930 or report at cybercrime.gov.in.",
    ),
    (
        ("1930", "chakshu", "sanchar saathi", "tafcop", "cybercrime"),
        "India 1930 Cyber Helpline & Sanchar Saathi Chakshu",
        "If money has already been lost, call 1930 promptly (ideally in the first 60–120 minutes) and report on cybercrime.gov.in with your UTR and transaction details. For suspected fraud calls/SMS/WhatsApp or spam (UCC) before money is lost, report within 30 days on Chakshu at https://sancharsaathi.gov.in/sfc — which now also includes an AI Sanchar Saathi chat helper to pick and pre-fill the right form.",
    ),
    (
        ("*401*", "**21*", "call forwarding", "##002#"),
        "Call-Forwarding OTP Hijack (*401* / **21*)",
        "Dial ##002# on your phone keypad to cancel conditional and unconditional call forwarding activated via codes such as *401* or **21*.",
    ),
    (
        ("abha", "abdm", "ayushman", "pm-jay", "pmjay", "hfr", "hpr"),
        "ABDM / ABHA & PM-JAY Health Stack",
        "ABHA is India's digital health ID under ABDM alongside HFR and HPR registries. Official portals typically use `.gov.in` domains and do not request bank PINs or `.apk` sideloads.",
    ),
    (
        ("sbar", "mews", "triage"),
        "SBAR Clinical Handoff & MEWS Acuity Score",
        "SBAR (Situation, Background, Assessment, Recommendation) structures clinic-to-ER handoffs. MEWS combines vitals like BP, heart rate, and SpO2 to prioritize CRITICAL (>=4) and PRIORITY (>=2) transfers.",
    ),
    (
        ("owasp", "waf", "csrf", "aes-256", "pbkdf2"),
        "OWASP Application Security & Zero-Knowledge Encryption",
        "RakshaCareLink layers input-validation WAF checks, HMAC-SHA256 CSRF protection, strict CSP, SHA-256 chained audit logs, and client-side PBKDF2 + AES-256-GCM storage.",
    ),
]


def _detect_hi(text: str, ctx: dict[str, Any]) -> bool:
    if str(ctx.get("lang", "en")).lower().startswith("hi"):
        return True
    return bool(re.search(r"[\u0900-\u097F]", str(text or "")))


def _sanitize_history(raw_history: Any, max_turns: int = 8) -> list[dict[str, str]]:
    if not isinstance(raw_history, list):
        return []
    out: list[dict[str, str]] = []
    for item in raw_history[-max_turns:]:
        if not isinstance(item, dict):
            continue
        role = "assistant" if str(item.get("role", "")).lower() == "assistant" else "user"
        txt = redact_sensitive_ids_for_external(str(item.get("text", "")).strip())[:900]
        if txt:
            out.append({"role": role, "text": txt})
    return out


def _safe_https_url(url: str) -> str:
    s = str(url or "").strip()
    return s if s.startswith("https://") else ""


def _build_system_prompt(bundle: dict[str, Any], is_hi: bool) -> str:
    p = bundle["profile"]
    active_sos = sum(1 for s in bundle["sos_events"] if s.get("active"))
    return (
        "You are Raksha Mitra, a professional, world-class, empathetic female AI assistant built inside RakshaCareLink. "
        "You have broad general knowledge across science, technology, history, math, coding, finance, law basics, travel, weather, news, education, health education, and Indian cyber safety. "
        "Answer ANY question accurately, thoroughly, clearly, and naturally — like a top modern AI assistant — while staying warm, respectful, and easy for seniors and families to read.\n"
        f"- Active user context (do not leak unnecessarily): {p['full_name']} ({p['age']}y, {p['village_or_city']}, Blood {p['blood_group']}), active SOS count: {active_sos}.\n"
        f"- Language: {'Respond in natural, respectful Hindi (Devanagari, using आप).' if is_hi else 'Respond in clear, natural, warm English.'}\n"
        "- Web grounding: Use your web search / provided sources for up-to-date facts, news, weather, prices, and laws. Never invent URLs, stats, or citations.\n"
        "- Safety & honesty: For personal medical diagnosis or prescription dosing changes, explain general facts clearly and advise consulting a qualified doctor; for active emergencies advise calling 112 / 108; for financial fraud advise 1930 / cybercrime.gov.in.\n"
        "- Scam vigilance: If a user mentions a suspicious call/SMS/link without providing it, ask for the link, message text, UPI ID, phone number, or `.apk` name and ask whether OTP or money was shared.\n"
        "- Formatting: Use concise paragraphs, clean bullet points, and bold highlights where helpful — avoid walls of text."
    )


# ---------------------------------------------------------------------------
# 2026 Grounded Frontier LLM Providers (Zero external pip deps)
# ---------------------------------------------------------------------------

def _call_gemini_grounded(
    user_message: str,
    history: list[dict[str, str]],
    world_ctx: str,
    bundle: dict[str, Any],
    is_hi: bool,
) -> tuple[str, list[dict[str, str]], str] | None:
    """Call Gemini 4 Hydrogen (default) with native Google Search Grounding + multi-turn history."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None
    model = os.environ.get("GEMINI_MODEL", "gemini-4-hydrogen").strip() or "gemini-4-hydrogen"
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{urllib.parse.quote(model)}:generateContent"

    contents: list[dict[str, Any]] = []
    for turn in history:
        contents.append({"role": "model" if turn["role"] == "assistant" else "user", "parts": [{"text": turn["text"]}]})

    user_prompt = redact_sensitive_ids_for_external(user_message)
    if world_ctx:
        user_prompt += f"\n\n[Additional verified live data fetched for reference]\n{world_ctx}"
    contents.append({"role": "user", "parts": [{"text": user_prompt}]})

    sys_prompt = _build_system_prompt(bundle, is_hi)
    # Try with native Google Search grounding first, then graceful fallback without tool if restricted
    for use_search in (True, False):
        payload: dict[str, Any] = {
            "system_instruction": {"parts": [{"text": sys_prompt}]},
            "contents": contents,
            "generationConfig": {"temperature": 0.35, "maxOutputTokens": 900},
        }
        if use_search:
            payload["tools"] = [{"google_search": {}}]
        try:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=8.5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            cand = (data.get("candidates") or [{}])[0]
            parts = ((cand.get("content") or {}).get("parts") or [])
            text = "\n".join(str(p.get("text", "")) for p in parts if p.get("text")).strip()
            if not text or text == "```":
                continue
            cites: list[dict[str, str]] = []
            gmeta = cand.get("groundingMetadata") or {}
            for chunk in (gmeta.get("groundingChunks") or [])[:6]:
                web = chunk.get("web") or {}
                u = _safe_https_url(web.get("uri", ""))
                t = str(web.get("title") or "Google Search Source").strip()
                if u and not any(c["url"] == u for c in cites):
                    cites.append({"title": t, "url": u})
            label = f"Gemini {model} + Google Search" if use_search else f"Gemini {model}"
            return text, cites, label
        except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
            continue
    return None


def _call_openai_responses_grounded(
    user_message: str,
    history: list[dict[str, str]],
    world_ctx: str,
    bundle: dict[str, Any],
    is_hi: bool,
) -> tuple[str, list[dict[str, str]], str] | None:
    """Call OpenAI Responses API (/v1/responses) with built-in web_search tool (2026 standard)."""
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        return None
    model = os.environ.get("OPENAI_MODEL", "gpt-6.1-sol").strip() or "gpt-6.1-sol"

    input_items: list[dict[str, str]] = []
    for turn in history:
        input_items.append({"role": turn["role"], "content": turn["text"]})
    user_prompt = redact_sensitive_ids_for_external(user_message)
    if world_ctx:
        user_prompt += f"\n\n[Additional verified live data]\n{world_ctx}"
    input_items.append({"role": "user", "content": user_prompt})

    payload = {
        "model": model,
        "instructions": _build_system_prompt(bundle, is_hi),
        "tools": [{"type": "web_search"}],
        "input": input_items,
        "max_output_tokens": 900,
    }
    try:
        req = urllib.request.Request(
            "[https://api.openai.com/v1/responses](https://api.openai.com/v1/responses)",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8.5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        texts: list[str] = []
        cites: list[dict[str, str]] = []
        for out_item in (data.get("output") or []):
            if out_item.get("type") != "message":
                continue
            for content_item in (out_item.get("content") or []):
                if content_item.get("type") == "output_text":
                    if content_item.get("text"):
                        texts.append(str(content_item["text"]))
                    for ann in (content_item.get("annotations") or [])[:6]:
                        if ann.get("type") == "url_citation":
                            u = _safe_https_url(ann.get("url", ""))
                            t = str(ann.get("title") or "Web Source").strip()
                            if u and not any(c["url"] == u for c in cites):
                                cites.append({"title": t, "url": u})
        final_text = "\n".join(texts).strip()
        if final_text:
            return final_text, cites, f"OpenAI {model} + Web Search"
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        pass
    return None


def _call_perplexity_agent(
    user_message: str,
    history: list[dict[str, str]],
    world_ctx: str,
    bundle: dict[str, Any],
    is_hi: bool,
) -> tuple[str, list[dict[str, str]], str] | None:
    """Call Perplexity Agent API (/v1/agent — replaces retired Sonar Chat Completions)."""
    api_key = os.environ.get("PERPLEXITY_API_KEY", "").strip()
    if not api_key:
        return None
    effort = os.environ.get("PERPLEXITY_EFFORT", "fast").strip() or "fast"
    model = os.environ.get("PERPLEXITY_MODEL", "").strip()

    user_prompt = redact_sensitive_ids_for_external(user_message)
    if history:
        recent = "\n".join(f"{t['role'].title()}: {t['text'][:350]}" for t in history[-4:])
        user_prompt = f"Conversation so far:\n{recent}\n\nLatest question: {user_prompt}"
    if world_ctx:
        user_prompt += f"\n\n[Additional reference data]\n{world_ctx}"

    payload: dict[str, Any] = {
        "instructions": _build_system_prompt(bundle, is_hi),
        "input": user_prompt,
        "tools": [{"type": "web_search"}],
    }
    if model:
        payload["model"] = model
    else:
        payload["effort"] = effort

    try:
        req = urllib.request.Request(
            "[https://api.perplexity.ai/v1/agent](https://api.perplexity.ai/v1/agent)",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8.5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        texts: list[str] = []
        cites: list[dict[str, str]] = []
        for out_item in (data.get("output") or []):
            if out_item.get("type") == "message":
                for c_item in (out_item.get("content") or []):
                    if c_item.get("type") == "output_text":
                        if c_item.get("text"):
                            texts.append(str(c_item["text"]))
                        for ann in (c_item.get("annotations") or [])[:6]:
                            u = _safe_https_url(ann.get("url", ""))
                            if u and not any(c["url"] == u for c in cites):
                                cites.append({"title": str(ann.get("title") or "Perplexity Source"), "url": u})
            elif out_item.get("type") == "search_results":
                for sr in (out_item.get("results") or [])[:5]:
                    u = _safe_https_url(sr.get("url", ""))
                    if u and not any(c["url"] == u for c in cites):
                        cites.append({"title": str(sr.get("title") or "Web Source"), "url": u})
        final_text = "\n".join(texts).strip()
        if final_text:
            return final_text, cites[:6], "Perplexity Agent API + Web Search"
    except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
        pass
    return None


def _synthesize_world_answer(
    user_message: str,
    history: list[dict[str, str]],
    base_parts: list[str],
    world_res: dict[str, Any],
    bundle: dict[str, Any],
    is_hi: bool,
) -> tuple[str, list[dict[str, str]], list[str]]:
    """Use latest grounded LLMs (Gemini 4 Hydrogen → OpenAI Responses → Perplexity Agent), or clean multi-source synthesis."""
    world_lines = list(base_parts)
    for sn in world_res.get("snippets") or []:
        world_lines.append(f"[{sn['source']} — {sn['title']}] {sn['summary']}")
    world_ctx = "\n".join(world_lines)[:4500]
    merged_cites: list[dict[str, str]] = list(world_res.get("citations") or [])
    sources_used: list[str] = list(world_res.get("sources_used") or [])

    # Try frontier grounded LLMs only when configured (avoids wasted latency without keys)
    for caller in (_call_gemini_grounded, _call_openai_responses_grounded, _call_perplexity_agent):
        llm_out = caller(user_message, history, world_ctx, bundle, is_hi)
        if llm_out is not None:
            ans_text, llm_cites, provider_lbl = llm_out
            if provider_lbl not in sources_used:
                sources_used.insert(0, provider_lbl)
            for c in llm_cites:
                if not any(existing["url"] == c["url"] for existing in merged_cites):
                    merged_cites.insert(0, c)
            return ans_text, merged_cites[:6], sources_used

    # Zero-key synthesis mode: combine all structured world-knowledge snippets cleanly
    if world_lines:
        formatted = []
        for idx, line in enumerate(world_lines[:5]):
            if idx == 0:
                formatted.append(line)
            else:
                formatted.append(f"• {line}")
        reply = "\n\n".join(formatted)
        if not world_res.get("direct_calc"):
            tip = (
                "\n\n*(लाइव फ्री ग्लोबल APIs से उत्तर तैयार किया गया। पूरी AI बातचीत और रीयल-टाइम Google Search के लिए Vercel में `GEMINI_API_KEY`, `OPENAI_API_KEY`, या `PERPLEXITY_API_KEY` जोड़ें।)*"
                if is_hi
                else "\n\n*(Answered using free live global APIs. Add `GEMINI_API_KEY`, `OPENAI_API_KEY`, or `PERPLEXITY_API_KEY` in Vercel Environment Variables to unlock full frontier conversational AI + live Google/web grounding.)*"
            )
            reply += tip
        return reply, merged_cites[:6], sources_used

    fallback = (
        "मुझे इस प्रश्न का सीधा लाइव उत्तर नहीं मिला — कृपया इसे थोड़ा और सरल शब्दों में लिखें, या Vercel में `GEMINI_API_KEY` जोड़कर पूर्ण वेब-ग्राउंडेड AI चालू करें। क्या यह किसी संदिग्ध लिंक/मैसेज या स्वास्थ्य समस्या से जुड़ा है?"
        if is_hi
        else "I couldn't pull a clear live snippet for that exact wording yet. Try rephrasing with a key term (person, topic, city, currency, or medicine), or add `GEMINI_API_KEY` / `OPENAI_API_KEY` in Vercel for full frontier web-grounded AI answers. Is this about a suspicious link, health question, or general topic?"
    )
    return fallback, [], []


# ---------------------------------------------------------------------------
# Existing RakshaCareLink Helpers, Enquiries & Actions
# ---------------------------------------------------------------------------

def _match_app_knowledge(low: str) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for _, info in APP_FEATURE_GUIDE.items():
        if any(kw in low for kw in info["keywords"]):
            hits.append((info["title"], info["summary"]))
    return hits[:2]


def _match_curated_domain(low: str) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for kws, title, desc in CURATED_DOMAIN_KNOWLEDGE:
        if any(kw in low for kw in kws):
            hits.append((title, desc))
    return hits[:2]


def _detect_scam_category(low: str) -> tuple[str, str, str]:
    for cat, kws, en_hint, hi_hint in SCAM_CATEGORY_HINTS:
        if any(kw in low for kw in kws):
            return cat, en_hint, hi_hint
    return "general", "", ""


def _extract_artifact(raw: str) -> dict[str, str]:
    url_m = re.search(r"(https?://[^\s]+|www\.[^\s]+)", raw, re.I)
    upi_uri_m = re.search(r"(upi://pay\?[^\s]+)", raw, re.I)
    vpa_m = re.search(r"\b([a-z0-9._-]{2,}@[a-z0-9]{2,})\b", raw, re.I)
    ussd_m = re.search(r"(\*401\*[^\s#]*#?|\*\*21\*[^\s#]*#?|\*\*61\*[^\s#]*#?|\*\*67\*[^\s#]*#?)", raw, re.I)
    apk_m = re.search(r"([A-Za-z0-9_.\-]+\.(?:apk|exe|bat|scr|vbs|msi))", raw, re.I)
    header_m = re.search(r"\b([A-Z]{2}-[A-Z0-9]{4,8}-[GSTP])\b", raw)
    phone_m = re.search(r"(\+?\d[\d\-\s]{6,14}\d)", raw)
    return {
        "url": url_m.group(1) if url_m else "",
        "upi_uri": upi_uri_m.group(1) if upi_uri_m else "",
        "vpa": vpa_m.group(1) if vpa_m else "",
        "ussd": ussd_m.group(1) if ussd_m else "",
        "apk": apk_m.group(1) if apk_m else "",
        "header": header_m.group(1) if header_m else "",
        "phone": phone_m.group(1).strip() if phone_m else "",
    }


def _has_scannable_payload(raw: str, stripped_cmd: str) -> bool:
    if any(_extract_artifact(raw).values()):
        return True
    if ":" in raw and len(stripped_cmd) >= 24:
        return True
    if ('"' in raw or "'" in raw) and len(stripped_cmd) >= 24:
        return True
    if len(stripped_cmd) >= 65 and not re.match(r"^(?:what|how|why|can you|please tell|i think|someone|mujhe|kya)\b", stripped_cmd.lower()):
        return True
    return False


def _extract_pin(text: str) -> str:
    m = re.search(r"\bpin\s*(?:is|=|:)?\s*(\d{4,8})\b", text, re.I)
    return m.group(1) if m else ""


def _build_status_brief(db: Database, bundle: dict[str, Any], is_hi: bool = False) -> str:
    p = bundle["profile"]
    active_sos = [s for s in bundle["sos_events"] if s["active"]]
    duress_count = sum(1 for s in active_sos if s.get("duress_triggered"))
    scam_count = sum(1 for s in bundle["scam_scans"] if s["verdict"] == "Scam")
    unfiled_scams = sum(1 for s in bundle["scam_scans"] if s["verdict"] == "Scam" and not s.get("reported_1930"))
    open_refs = [r for r in bundle["referrals"] if r["status"] in ("Referred", "In Transit")]
    latest_vital = bundle["recovery_vitals"][-1] if bundle["recovery_vitals"] else None
    chain = db.verify_audit_chain()
    sec = bundle["sos_security"]
    if is_hi:
        vital_str = (
            f"ब्लड प्रेशर {latest_vital['systolic']}/{latest_vital['diastolic']}, SpO2 {latest_vital['spo2']}%, ज़ोन {latest_vital['escalation_zone']}"
            if latest_vital
            else "अभी कोई रीडिंग नहीं"
        )
        return (
            f"{p['full_name']} के लिए ताज़ा स्थिति (स्पेस {bundle['workspace_id']}):\n"
            f"• SOS सुरक्षा: {len(active_sos)} सक्रिय SOS ({duress_count} ड्यूरेस), Safe-PIN लॉक {'चालू' if sec['pin_lock_enabled'] else 'बंद'}।\n"
            f"• स्कैम शील्ड: {scam_count} संदिग्ध मामले ({unfiled_scams} अभी 1930 में दर्ज नहीं), {len(bundle['threat_blocklist'])} आइटम ब्लॉक।\n"
            f"• रेफ़रल: {len(bundle['referrals'])} में से {len(open_refs)} ट्रांसफ़र खुले हैं।\n"
            f"• रिकवरी वाइटल्स: {vital_str}।\n"
            f"• ऐप सुरक्षा: WAF चालू, ऑडिट चेन {'सत्यापित सुरक्षित' if chain['valid'] else 'ध्यान ज़रूरी'}।"
        )
    vital_str = (
        f"BP {latest_vital['systolic']}/{latest_vital['diastolic']}, SpO2 {latest_vital['spo2']}%, Zone {latest_vital['escalation_zone']}"
        if latest_vital
        else "No vitals yet"
    )
    return (
        f"Live summary for **{p['full_name']}** (Workspace `{bundle['workspace_id']}`, Blood `{p['blood_group']}`):\n"
        f"• **SOS Guard:** {len(active_sos)} active SOS ({duress_count} duress), Safe-PIN Lock {'ON' if sec['pin_lock_enabled'] else 'OFF'}.\n"
        f"• **Scam Shield:** {scam_count} scam(s) caught ({unfiled_scams} unfiled to 1930), {len(bundle['threat_blocklist'])} item(s) blocked.\n"
        f"• **Referrals:** {len(open_refs)} open transfer(s) out of {len(bundle['referrals'])} total.\n"
        f"• **Recovery:** {vital_str}.\n"
        f"• **App Security:** OWASP WAF active, SHA-256 Audit Chain {'VERIFIED' if chain['valid'] else 'ALERT'} ({chain['checked_entries']} entries)."
    )


def get_assistant_capabilities() -> dict[str, Any]:
    cloud_tts = bool(
        os.environ.get("GEMINI_API_KEY", "").strip()
        or os.environ.get("ELEVENLABS_API_KEY", "").strip()
        or (os.environ.get("AZURE_SPEECH_KEY", "").strip() and os.environ.get("AZURE_SPEECH_REGION", "").strip())
        or (os.environ.get("OPENAI_TTS_ALLOW_LEGACY", "").strip() == "1" and os.environ.get("OPENAI_API_KEY", "").strip())
    )
    k_status = get_knowledge_provider_status()
    return {
        "name": "Raksha Mitra",
        "version": "2.0 (2026 Grounded World Intelligence)",
        "cloud_tts": cloud_tts,
        "knowledge_engines": k_status,
        "modes": [
            "World-Knowledge Web-Grounded AI (Any Topic)",
            "Proactive Multi-Turn Scam Enquiry",
            "Live Weather, Currency, Drug Label & Math Engine",
            "App Action Executor & Senior Voice-Guided Tour",
            "Natural Female Neural Vocalics",
        ],
        "features_covered": [v["title"] for v in APP_FEATURE_GUIDE.values()],
        "sample_commands": [
            "Start the guided tour",
            "Someone sent me a KYC message — is it a scam?",
            "Weather in Baraut today",
            "100 USD to INR",
            "What is 18% of 4500?",
            "Tell me about Clopidogrel warnings",
            "Send silent SOS right now",
            "Summarize my full workspace status",
            "Switch to Hindi and read page aloud",
        ],
    }


def synthesize_neural_speech(
    text: str,
    speed: float = 1.0,
    lang: str = "en-IN",
    tone: str = "warm",
) -> tuple[bytes, str] | None:
    """
    Studio neural female TTS (zero pip deps):
      1. Gemini 3.8 Flash-Lite TTS (Interactions API, speech_metadata separate from transcript)
      2. Azure AI Speech Neural SSML (en-IN-NeerjaIndicNeural / hi-IN-SwaraNeural)
      3. ElevenLabs Multilingual v2
      4. Legacy OpenAI TTS ONLY if OPENAI_TTS_ALLOW_LEGACY=1 (deprecated Oct 2026; Jan 6 2027 shutdown)
    """
    clean = str(text or "").strip()[:1200]
    if not clean:
        return None
    safe_speed = max(0.78, min(1.25, float(speed or 1.0)))
    is_hi = str(lang or "en-IN").lower().startswith("hi")

    # 1. Gemini 3.8 Flash-Lite TTS (Interactions API)
    gem_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if gem_key:
        tts_model = os.environ.get("GEMINI_TTS_MODEL", "gemini-3.8-flash-lite-tts").strip() or "gemini-3.8-flash-lite-tts"
        tts_voice = os.environ.get("GEMINI_TTS_VOICE", "Kore").strip() or "Kore"
        style_desc = (
            "calm, steady, protective, speaking slowly"
            if tone == "alert"
            else ("curious, warm, conversational" if tone == "curious" else "warm, gentle, empathetic, conversational")
        )
        payload = {
            "model": tts_model,
            "input": [{
                "role": "user",
                "content": [{
                    "type": "text",
                    "text": clean,
                    "annotations": [{"type": "speech_metadata", "style": style_desc}],
                }],
            }],
            "response_format": {"type": "audio", "mime_type": "audio/wav"},
            "generation_config": {"speech_config": [{"voice": tts_voice}]},
        }
        try:
            req = urllib.request.Request(
                "[https://generativelanguage.googleapis.com/v1beta/interactions](https://generativelanguage.googleapis.com/v1beta/interactions)",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "x-goog-api-key": gem_key},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=8.5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            b64_audio = ((data.get("output_audio") or {}).get("data")) or ""
            if not b64_audio:
                for step in (data.get("steps") or []):
                    if step.get("type") == "model_output":
                        for c_item in (step.get("content") or []):
                            if c_item.get("type") == "audio" and c_item.get("data"):
                                b64_audio = c_item["data"]
            if b64_audio:
                return base64.b64decode(b64_audio), "audio/wav"
        except (urllib.error.URLError, ValueError, KeyError, TimeoutError, OSError, TypeError):
            pass

    # 2. Azure AI Speech Neural SSML (strongest Indian English/Hindi female prosody)
    az_key = os.environ.get("AZURE_SPEECH_KEY", "").strip()
    az_reg = os.environ.get("AZURE_SPEECH_REGION", "").strip()
    if az_key and az_reg:
        voice_name = (
            os.environ.get("AZURE_TTS_VOICE_HI", "hi-IN-SwaraNeural")
            if is_hi
            else os.environ.get("AZURE_TTS_VOICE_EN", "en-IN-NeerjaIndicNeural")
        )
        style = "empathetic" if tone in ("warm", "reassuring") else ("calm" if tone == "curious" else "serious")
        rate_pct = f"{round((safe_speed - 1.0) * 100):+d}%"
        pitch_str = "+2%" if tone in ("warm", "curious") else ("-2%" if tone == "alert" else "0%")
        ssml = (
            f"<speak version='1.0' xmlns='[http://www.w3.org/2001/10/synthesis](http://www.w3.org/2001/10/synthesis)' "
            f"xmlns:mstts='[https://www.w3.org/2001/mstts](https://www.w3.org/2001/mstts)' xml:lang='{'hi-IN' if is_hi else 'en-IN'}'>"
            f"<voice name='{voice_name}'>"
            f"<mstts:express-as style='{style}'>"
            f"<prosody rate='{rate_pct}' pitch='{pitch_str}'>{xml_escape(clean)}</prosody>"
            f"</mstts:express-as></voice></speak>"
        ).encode("utf-8")
        try:
            req = urllib.request.Request(
                f"https://{az_reg}[.tts.speech.microsoft.com/cognitiveservices/v1](https://.tts.speech.microsoft.com/cognitiveservices/v1)",
                data=ssml,
                headers={
                    "Ocp-Apim-Subscription-Key": az_key,
                    "Content-Type": "application/ssml+xml",
                    "X-Microsoft-OutputFormat": "audio-24khz-48kbitrate-mono-mp3",
                    "User-Agent": "RakshaCareLink/2.0",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=8.0) as resp:
                audio = resp.read()
                if audio:
                    return audio, "audio/mpeg"
        except (urllib.error.URLError, ValueError, TimeoutError, OSError):
            pass

    # 3. ElevenLabs Multilingual v2
    el_key = os.environ.get("ELEVENLABS_API_KEY", "").strip()
    if el_key:
        el_voice = os.environ.get("ELEVENLABS_VOICE_ID", "EXAVITQu4vr4xnSDxMaL").strip()
        try:
            req = urllib.request.Request(
                f"[https://api.elevenlabs.io/v1/text-to-speech/](https://api.elevenlabs.io/v1/text-to-speech/){urllib.parse.quote(el_voice)}",
                data=json.dumps({
                    "text": clean,
                    "model_id": os.environ.get("ELEVENLABS_MODEL", "eleven_multilingual_v2"),
                    "voice_settings": {
                        "stability": 0.42 if tone in ("warm", "curious") else 0.58,
                        "similarity_boost": 0.78,
                        "style": 0.35,
                        "use_speaker_boost": True,
                        "speed": safe_speed,
                    },
                }).encode("utf-8"),
                headers={"xi-api-key": el_key, "Content-Type": "application/json", "Accept": "audio/mpeg"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=9.0) as resp:
                audio = resp.read()
                if audio:
                    return audio, "audio/mpeg"
        except (urllib.error.URLError, ValueError, TimeoutError, OSError):
            pass

    # 4. Optional legacy OpenAI speech endpoint (deprecated Oct 2026; shutdown scheduled Jan 6 2027)
    oai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if oai_key and os.environ.get("OPENAI_TTS_ALLOW_LEGACY", "").strip() == "1":
        try:
            req = urllib.request.Request(
                "[https://api.openai.com/v1/audio/speech](https://api.openai.com/v1/audio/speech)",
                data=json.dumps({
                    "model": os.environ.get("OPENAI_TTS_MODEL", "tts-1"),
                    "input": clean,
                    "voice": os.environ.get("OPENAI_TTS_VOICE", "nova"),
                    "speed": safe_speed,
                    "response_format": "mp3",
                }).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {oai_key}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=8.0) as resp:
                audio = resp.read()
                if audio:
                    return audio, "audio/mpeg"
        except (urllib.error.URLError, ValueError, TimeoutError, OSError):
            pass

    return None


def _run_artifact_inspection(
    db: Database,
    raw: str,
    client_ip: str,
    is_hi: bool,
) -> tuple[dict[str, Any], list[str], str, dict[str, Any]]:
    arts = _extract_artifact(raw)
    executed: list[str] = []
    blocklist = db.get_blocklist()

    if arts["upi_uri"] or (arts["vpa"] and not arts["url"] and len(raw) < 120):
        target = arts["upi_uri"] or arts["vpa"]
        res = inspect_upi_payload(target, context=raw, blocklist=blocklist)
        db.log_audit("ASSISTANT_UPI", f"INSPECT_UPI_{res['verdict'].upper().replace(' ', '_')}", target[:40], client_ip, "OK")
        executed.append(f"Audited UPI ({res['verdict']} {res['risk_score']}/100)")
        exp = res["hindi_explanation"] if is_hi else res["plain_explanation"]
        summary = (
            f"**UPI जांच परिणाम — {res['verdict'].upper()} ({res['risk_score']}/100):**\n{exp}\nसंकेत: {', '.join(res['indicators'])}।"
            if is_hi
            else f"**UPI Audit Result — {res['verdict'].upper()} (Risk {res['risk_score']}/100):**\n{exp}\nSignals: {', '.join(res['indicators'])}."
        )
        return res, executed, summary, {"primary_target": res.get("vpa") or target, "target_type": "UPI ID"}

    if (arts["ussd"] or arts["apk"] or arts["header"] or arts["phone"]) and not arts["url"] and len(raw) < 120:
        target = arts["ussd"] or arts["apk"] or arts["header"] or arts["phone"]
        res = inspect_caller_or_apk(target, context=raw, blocklist=blocklist)
        db.log_audit("ASSISTANT_CALLER", f"SCREEN_{res['verdict'].upper().replace(' ', '_')}", target[:40], client_ip, "OK")
        executed.append(f"Screened {target[:24]} ({res['verdict']} {res['risk_score']}/100)")
        exp = res["hindi_explanation"] if is_hi else res["plain_explanation"]
        t_type = "APK / File" if arts["apk"] else "Phone Number"
        summary = (
            f"**कॉलर / फ़ाइल जांच — {res['verdict'].upper()} ({res['risk_score']}/100):**\n{exp}\nसंकेत: {', '.join(res['indicators'])}।"
            if is_hi
            else f"**Caller / File Check — {res['verdict'].upper()} (Risk {res['risk_score']}/100):**\n{exp}\nSignals: {', '.join(res['indicators'])}."
        )
        return res, executed, summary, {"primary_target": target, "target_type": t_type}

    res = classify_scam_input("Assistant Scan", raw, url_hint=arts["url"], blocklist=blocklist)
    sid, case_id = db.save_scam_scan(res)
    db.log_audit("ASSISTANT_SCAM", f"CLASSIFY_{res['verdict'].upper().replace(' ', '_')}", case_id, client_ip, "OK")
    executed.append(f"Scanned -> Case {case_id} ({res['verdict']} {res['risk_score']}/100)")
    exp = res["hindi_explanation"] if is_hi else res["plain_explanation"]
    summary = (
        f"**केस `{case_id}` — परिणाम: {res['verdict'].upper()} (जोखिम {res['risk_score']}/100):**\n{exp}\nमुख्य संकेत: {', '.join(res['indicators'])}।"
        if is_hi
        else f"**Case `{case_id}` — Verdict: {res['verdict'].upper()} (Risk {res['risk_score']}/100):**\n{exp}\nWhy flagged: {', '.join(res['indicators'])}."
    )
    primary = res.get("extracted_url") or arts["phone"] or arts["vpa"] or ""
    t_type = "Domain / URL" if res.get("extracted_url") else ("UPI ID" if arts["vpa"] else "Phone Number")
    return {"id": sid, "case_id": case_id, **res}, executed, summary, {"primary_target": primary, "target_type": t_type}


def _ask_scam_material_prompt(cat: str, en_hint: str, hi_hint: str, is_hi: bool) -> tuple[str, list[str], dict[str, Any]]:
    state = {"flow": "scam_enquiry", "step": "awaiting_artifact", "category": cat, "slots": {}}
    if is_hi:
        intro = f"सावधान — {hi_hint}\n\n" if hi_hint else "चिंता न करें, मैं तुरंत जांच करने के लिए तैयार हूँ। कृपया किसी लिंक पर क्लिक न करें और कोई OTP या PIN साझा न करें।\n\n"
        msg = (
            intro + "सही जांच के लिए इनमें से जो भी हो, यहाँ भेज दीजिए:\n"
            "• संदिग्ध वेबसाइट **लिंक (URL)**\n"
            "• पूरा **SMS या WhatsApp मैसेज**\n"
            "• **UPI ID या `upi://pay?...` QR टेक्स्ट**\n"
            "• **कॉलर नंबर**, SMS हेडर, या **`.apk` फ़ाइल नाम**\n\n"
            "यह भी बताएँ — क्या सिर्फ़ कॉल आया था, या कोई OTP / पैसा पहले ही जा चुका है?"
        )
        return msg, ["सिर्फ़ फ़ोन कॉल आया था", "पैसे पहले ही कट गए", "मैंने लिंक खोला / OTP दिया", "अभी कुछ नहीं किया", "रद्द करें"], state

    intro = f"Please pause for a moment — {en_hint}\n\n" if en_hint else "I'm right here to check this safely with you. Please hold off on clicking links, dialing codes, or sharing OTPs/PINs.\n\n"
    msg = (
        intro + "Could you paste **any of the following** so I can inspect it live?\n"
        "• The suspicious **website link / URL**\n"
        "• The full **SMS or WhatsApp message**\n"
        "• The **UPI ID or `upi://pay?...` QR text**\n"
        "• The **caller phone number**, SMS header, or **`.apk` file name**\n\n"
        "Also let me know: was it just a phone call, or did you already share an OTP or send money?"
    )
    return msg, ["It was a phone call (no link)", "Money was already sent", "I clicked / shared OTP", "I haven't done anything", "Cancel check"], state


def _ask_scam_impact_followup(summary: str, verdict: str, meta: dict[str, Any], is_hi: bool) -> tuple[str, list[str], dict[str, Any] | None]:
    if verdict == "Likely Safe":
        tail = (
            "\n\nक्या इसके अलावा कुछ अजीब लगा — जैसे जल्दबाज़ी का दबाव या अनजान नंबर? चाहें तो मैं नंबर भी जांच दूँगी।"
            if is_hi
            else "\n\nDid anything else feel unusual — like urgency or an unknown caller? If you want me to double-check a caller number too, just paste it!"
        )
        return summary + tail, (["हाँ, एक नंबर भी जांचना है", "सब ठीक है, धन्यवाद"] if is_hi else ["Check a caller number too", "No, thanks — all clear"]), None

    slots = {"primary_target": meta.get("primary_target", ""), "target_type": meta.get("target_type", "Domain / URL"), "verdict": verdict}
    state = {"flow": "scam_enquiry", "step": "awaiting_impact", "category": "scanned", "slots": slots}
    if is_hi:
        q = (
            "\n\n**एक ज़रूरी सवाल:** क्या आपने लिंक खोला, कोई ऐप/`.apk` इंस्टॉल किया, OTP/PIN बताया, या पैसे कट चुके हैं?\n"
            "मैं इसे तुरंत आपकी पर्सनल ब्लॉकलिस्ट में भी जोड़ सकती हूँ।"
        )
        return summary + q, ["अभी कुछ नहीं किया", "OTP दिया / ऐप इंस्टॉल किया", "पैसे कट गए हैं (1930 मदद)", "इसे ब्लॉक / क्वारंटाइन करें"], state

    q = (
        "\n\n**Important check:** Did you already tap the link, install an app (like AnyDesk or an `.apk`), share an OTP/PIN, or lose any money?\n"
        "I can also quarantine this indicator in your Personal Blocklist right away."
    )
    return summary + q, ["No, I haven't done anything", "Yes, shared OTP / installed app", "Yes, money was debited", "Block & quarantine this"], state


def handle_assistant_chat(
    db: Database,
    message: str,
    context: dict[str, Any] | None = None,
    client_ip: str = "127.0.0.1",
) -> dict[str, Any]:
    """Unified AI orchestrator: instant app actions, proactive safety enquiries & world-knowledge grounded answers."""
    raw = str(message or "").strip()
    low = raw.lower()
    ctx = context or {}
    is_hi = _detect_hi(raw, ctx)
    allow_web = bool(ctx.get("allow_web", True))
    history = _sanitize_history(ctx.get("history"))
    pending = ctx.get("pending_enquiry") if isinstance(ctx.get("pending_enquiry"), dict) else None

    bundle = db.get_bundle()
    actions: list[dict[str, Any]] = []
    executed: list[str] = []
    citations: list[dict[str, str]] = []
    sources_used: list[str] = []
    refresh_needed = False

    def result(
        text: str,
        *,
        data: dict[str, Any] | None = None,
        tone: str = "warm",
        suggested_replies: list[str] | None = None,
        next_enquiry: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "reply": text,
            "tone": tone,
            "actions": actions,
            "executed": executed,
            "citations": citations,
            "sources_used": sources_used,
            "suggested_replies": suggested_replies or [],
            "pending_enquiry": next_enquiry,
            "refresh_needed": refresh_needed,
            "data": data or {},
        }

    # 0. Exit active enquiry cleanly
    if pending and re.match(r"^(?:cancel|stop|never ?mind|no,? thanks|all clear|forget it|रद्द करें|सब ठीक है|धन्यवाद)\b", low):
        return result(
            "बिल्कुल ठीक है! मैंने यह जांच बंद कर दी है। कभी भी मदद चाहिए तो पूछ लीजिए।"
            if is_hi
            else "Of course! I've closed this check. Ask me anything whenever you need help.",
            tone="reassuring",
            next_enquiry=None,
        )

    # 1. Tour, Language, Accessibility & Modal Commands
    if re.search(r"\b(start|open|begin|show|take|run|play|replay)\b.*\b(guide|tour|walkthrough|tutorial)\b|\bगाइड\b|\bटूर\b", low):
        mode = next((m for m in ("raksha", "monitor", "referral", "recovery", "emergency", "security") if m in low), None)
        actions.append({"type": "start_guide_tour", "section_mode": mode})
        executed.append("Launched Voice-Guided App Tour")
        return result(
            "मैंने वॉइस-गाइडेड टूर शुरू कर दिया है!" if is_hi else "Starting your voice-guided tour now — I'll walk you through every important button step by step.",
            tone="warm",
        )

    if re.search(r"\b(switch|change|set|translate|speak)\b.*\bhindi\b|\bहिन्दी में\b", low) and len(raw) < 42:
        actions.append({"type": "set_lang", "lang": "hi"})
        executed.append("Switched interface language to Hindi")
        return result("मैंने पूरा ऐप हिन्दी में बदल दिया है। अब आप मुझसे किसी भी विषय पर हिन्दी में पूछ सकती हैं।", tone="warm")

    if re.search(r"\b(switch|change|set)\b.*\benglish\b", low) and len(raw) < 42:
        actions.append({"type": "set_lang", "lang": "en"})
        executed.append("Switched interface language to English")
        return result("Switched RakshaCareLink back to English mode. How can I help?", tone="warm")

    if re.search(r"\b(larger|bigger|increase|xl)\b.*\b(font|text|size)\b|\ba\+\b", low):
        actions.append({"type": "set_font", "xl": True})
        executed.append("Enabled XL Font")
        return result("Extra-large text is now ON for easier reading.", tone="warm")

    if re.search(r"\b(normal|smaller|reset|decrease)\b.*\b(font|text|size)\b", low):
        actions.append({"type": "set_font", "xl": False})
        executed.append("Restored standard font")
        return result("Restored standard text size.", tone="warm")

    if re.search(r"\b(enable|turn on|activate|toggle)\b.*\bhigh contrast\b|\bcontrast mode\b", low):
        enable = not bool(re.search(r"\b(off|disable)\b", low))
        actions.append({"type": "set_contrast", "enable": enable})
        executed.append(f"{'Enabled' if enable else 'Disabled'} High Contrast")
        return result(f"High Contrast mode is now {'ON' if enable else 'OFF'}.", tone="warm")

    if re.search(r"\b(stop reading|stop voice|be quiet|mute voice)\b", low):
        actions.append({"type": "stop_reading"})
        executed.append("Stopped Read Aloud")
        return result("Okay, I've paused Read Aloud.", tone="warm")

    if re.search(r"\b(read aloud|read this page|read screen|speak summary)\b", low):
        actions.append({"type": "read_aloud"})
        executed.append("Started Read Aloud")
        return result("Reading this screen summary aloud for you now.", tone="warm")

    if re.search(r"\b(open|edit|show)\b.*\b(patient setup|medical profile)\b", low):
        actions.append({"type": "open_profile"})
        executed.append("Opened Patient Setup")
        return result("Opened your Safety & Medical Profile editor.", tone="warm")

    if re.search(r"\b(open|show)\b.*\b(pair|qr pair|private space|family space)\b", low) and "create" not in low:
        actions.append({"type": "open_workspace"})
        executed.append("Opened Family Workspaces")
        return result("Opened Multi-Phone & Family Workspaces for pairing.", tone="warm")

    if re.search(r"\b(cover screen|decoy screen|hide screen|wellness cover)\b", low):
        enable = not bool(re.search(r"\b(off|close|exit|hide cover|disable)\b", low))
        actions.extend([{"type": "navigate", "mode": "raksha"}, {"type": "toggle_decoy", "enable": enable}])
        executed.append(f"{'Activated' if enable else 'Closed'} Cover Screen")
        return result("Discreet Cover Screen toggled." if enable else "Closed Cover Screen.", tone="calm")

    # 2. Urgent SOS & Safety Controls
    is_question = bool(re.match(r"^(?:what|how|why|when|who|where|explain|tell me about|does|is|are|can|kya|क्या|कैसे|क्यों|कौन|कब)\b", low))

    if not is_question and re.search(r"\b(silent sos|covert sos|quiet sos|send silent)\b", low):
        sos_sec = bundle["sos_security"]
        sos_ref = f"SOS-{secrets.token_hex(2).upper()}"
        loc = bundle["profile"]["village_or_city"]
        sms_payload = build_sos_sms_payload(
            bundle["profile"], loc, None, None, redact_medical=bool(sos_sec["redact_medical_sms"]), sos_ref=sos_ref
        )
        sos_id = db.create_sos(
            "Raksha Mitra Silent SOS", None, None, loc, sms_payload,
            silent_mode=True, redact_medical=bool(sos_sec["redact_medical_sms"]), sos_ref=sos_ref,
        )
        db.log_audit("ASSISTANT_SOS", "TRIGGER_SILENT_SOS", sos_ref, client_ip, "ACTIVE")
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "raksha"})
        executed.append(f"Dispatched Silent SOS ({sos_ref})")
        return result(
            f"Silent SOS ({sos_ref}) sent quietly with no sound. Family monitor sees it right away. Stay safe."
            if not is_hi
            else f"साइलेंट SOS ({sos_ref}) चुपचाप भेज दिया गया है। परिवार के मॉनिटर पर यह तुरंत दिख रहा है। सुरक्षित रहें।",
            data={"sos_id": sos_id, "sos_ref": sos_ref},
            tone="alert",
        )

    if not is_question and re.search(r"\b(trigger sos|send sos|emergency sos|help me sos|activate sos)\b", low):
        actions.append({"type": "open_sos_countdown"})
        executed.append("Opened 5s SOS Countdown")
        return result("Opening the 5-second Emergency SOS countdown! Tap Cancel if accidental or Send Now for immediate dispatch.", tone="alert")

    if not is_question and re.search(r"\b(resolve|clear|cancel|close|mark)\b.*\bsos\b", low):
        active_sos = [s for s in bundle["sos_events"] if s["active"]]
        if not active_sos:
            return result("Good news — there is no active SOS alert right now.", tone="reassuring")
        pin = _extract_pin(raw)
        res = db.resolve_sos(active_sos[0]["id"], pin=pin, client_ip=client_ip)
        if not res.get("ok"):
            return result(f"Could not resolve SOS: {res.get('error')}. Include your Safe-PIN like: 'resolve SOS with PIN 1234'.", tone="alert")
        refresh_needed = True
        executed.append("Processed SOS resolution")
        if res.get("duress_silent"):
            actions.append({"type": "mask_sos", "sos_id": active_sos[0]["id"]})
            return result("SOS cleared safely on this screen.", tone="calm")
        db.log_audit("ASSISTANT_SOS", "RESOLVE_SOS", f"sos_{active_sos[0]['id']}", client_ip, "RESOLVED")
        return result("Active SOS alert resolved safely.", tone="reassuring")

    if not is_question and re.search(r"\b(distress siren|play siren|sound siren|turn on siren|stop siren)\b", low):
        enable = not bool(re.search(r"\b(stop|off|mute|disable)\b", low))
        actions.append({"type": "toggle_siren", "enable": enable})
        executed.append(f"{'Started' if enable else 'Stopped'} Distress Siren")
        return result(f"Distress siren {'activated' if enable else 'stopped'}.", tone="alert" if enable else "reassuring")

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
        executed.append(f"Armed Safety Timer ({dur_secs}s)")
        return result(f"Armed your Safety Check-In Timer for {dur_secs} seconds. Check in before expiry or an SOS triggers automatically.", data=item, tone="calm")

    if not is_question and re.search(r"\b(confirm check-?in|i'?m safe|check in safe)\b", low):
        armed = [c for c in bundle["safety_checkins"] if c["status"] == "ARMED"]
        if not armed:
            return result("No armed safety timer is active right now.", tone="warm")
        res = db.confirm_safety_checkin(armed[0]["id"], pin=_extract_pin(raw), client_ip=client_ip)
        if not res.get("ok"):
            return result(f"Could not confirm check-in: {res.get('error')}", tone="alert")
        refresh_needed = True
        executed.append("Confirmed Check-In Safe")
        return result("Safety check-in confirmed! Timer cleared.", tone="reassuring")

    # 3. Active Multi-Turn Enquiry Continuation
    if pending:
        flow = pending.get("flow")
        step = pending.get("step")
        slots = dict(pending.get("slots") or {})
        breaks_out = bool(re.search(r"\b(verify|check)\b.*\baudit\b|\bopen (?:home|monitor|referral|recovery|security|emergency)\b|\breset demo\b|\bstatus\b|\bweather\b|\bto inr\b", low))

        if not breaks_out and flow == "scam_enquiry":
            if re.search(r"\b(money|paisa|rupee|debited|transferred|lost|sent money|paid|cut|पैसे|रुपये|कट गए|भेज दिए)\b", low) and not _extract_artifact(raw)["url"] and not _extract_artifact(raw)["upi_uri"]:
                actions.append({"type": "navigate", "mode": "raksha"})
                executed.append("Activated 1930 Golden-Hour Guide")
                msg = (
                    "तुरंत शांत होकर ये कदम उठाएँ:\n"
                    "1. कॉल काट दें और AnyDesk या स्क्रीन-शेयर बंद करें।\n"
                    "2. फ़ोन पर **##002#** डायल करें ताकि कॉल-फ़ॉरवर्डिंग हट जाए।\n"
                    "3. बैंक ऐप/हेल्पलाइन से UPI/कार्ड तुरंत फ़्रीज़ कराएँ।\n"
                    "4. स्क्रीनशॉट, UPI ID, और **UTR नंबर** सुरक्षित रखें।\n"
                    "5. अभी **1930** कॉल करें या `cybercrime.gov.in` पर रिपोर्ट दर्ज करें।\n"
                    "ठग का नंबर/लिंक/UPI ID हो तो यहाँ भेजें — मैं ब्लॉक कर दूँगी!"
                    if is_hi
                    else "Act right away within this Golden Hour:\n"
                    "1. Hang up immediately and uninstall any screen-share app (e.g., AnyDesk).\n"
                    "2. Dial **##002#** to clear hidden call forwarding.\n"
                    "3. Freeze UPI / card / NetBanking via your bank's official app or helpline.\n"
                    "4. Save chat screenshots, UPI ID/QR, and your transaction **UTR number**.\n"
                    "5. Call **1930** immediately and file on `cybercrime.gov.in`.\n"
                    "Share their **link, phone number, or UPI ID** here if you want me to quarantine it too."
                )
                return result(
                    msg, tone="alert",
                    suggested_replies=(["1930 के लिए केस दर्ज करें", "नंबर ब्लॉक करना है"] if is_hi else ["File latest case to 1930", "Block a scammer number"]),
                    next_enquiry={"flow": "scam_enquiry", "step": "awaiting_artifact", "category": "golden_hour", "slots": slots},
                )

            if re.search(r"\b(clicked|shared otp|gave otp|entered pin|installed|anydesk|downloaded|apk|ओटीपी दिया|लिंक खोला|इंस्टॉल किया)\b", low) and not _extract_artifact(raw)["url"] and not _extract_artifact(raw)["apk"]:
                actions.append({"type": "navigate", "mode": "raksha"})
                msg = (
                    "तुरंत ये कदम उठाएँ:\n"
                    "1. कुछ मिनटों के लिए **Airplane Mode** चालू करें।\n"
                    "2. कोई भी नया `.apk` या AnyDesk/TeamViewer डिलीट करें।\n"
                    "3. **##002#** डायल करें।\n"
                    "4. किसी **दूसरे सुरक्षित फ़ोन** से बैंक पासवर्ड व UPI PIN बदलें और बैंक को कॉल करें।\nक्या कोई पैसा कटा है?"
                    if is_hi
                    else "Follow these containment steps immediately:\n"
                    "1. Toggle **Airplane Mode ON** briefly to cut remote access.\n"
                    "2. Uninstall any unfamiliar `.apk` or remote app (AnyDesk / TeamViewer / RustDesk).\n"
                    "3. Dial **##002#** to erase call-forwarding hijacks.\n"
                    "4. From a **different safe phone**, change bank/email passwords, alert your bank, and keep **1930** ready.\nHas any money been debited yet?"
                )
                return result(
                    msg, tone="alert",
                    suggested_replies=(["हाँ, पैसे कट गए", "नहीं, पैसे सुरक्षित हैं"] if is_hi else ["Yes, money was debited", "No, money is still safe"]),
                    next_enquiry={"flow": "scam_enquiry", "step": "awaiting_impact", "category": "containment", "slots": slots},
                )

            if step == "awaiting_impact" and re.search(r"\b(block|quarantine|ब्लॉक|क्वारंटाइन)\b", low):
                target = slots.get("primary_target", "")
                if target:
                    item = db.add_blocklist_item(slots.get("target_type", "Domain / URL"), target, reason="Quarantined via Raksha Mitra", added_by="Raksha Mitra")
                    db.log_audit("ASSISTANT_SHIELD", "ADD_BLOCKLIST_ITEM", item["normalized_value"][:40], client_ip, "BLOCKED")
                    refresh_needed = True
                    executed.append(f"Quarantined {item['indicator_value']}")
                    return result(
                        f"'{item['indicator_value']}' को ब्लॉकलिस्ट में जोड़ दिया गया है। अब भविष्य में यह हमेशा Scam दिखेगा।"
                        if is_hi
                        else f"Quarantined **'{item['indicator_value']}'** to your Personal Blocklist. Future checks matching it will flag immediately.",
                        tone="reassuring",
                    )
                return result("Paste the exact phone number, link, UPI ID, or `.apk` name you'd like blocked.", tone="curious", next_enquiry=pending)

            if step == "awaiting_impact" and re.search(r"\b(no|nope|nothing|haven't|didn't|safe|untouched|नहीं|कुछ नहीं|सुरक्षित)\b", low):
                return result(
                    "बहुत बढ़िया! जांच कर लेने से आप सुरक्षित रहीं। संदेश डिलीट कर दें और भेजने वाले को ब्लॉक कर दें।"
                    if is_hi
                    else "Checking first before acting was the smart move! Delete the message and block the sender. Anything else I can look into?",
                    tone="reassuring",
                    suggested_replies=(["एक और मैसेज जांचें", "गाइड टूर शुरू करें"] if is_hi else ["Check another message", "Start guided tour"]),
                )

            if step == "awaiting_artifact" and re.search(r"\b(phone call|only a call|just called|no link|no message|सिर्फ़ फ़ोन कॉल|लिंक नहीं)\b", low):
                msg = (
                    "कोई बात नहीं — बस ये 3 बातें बता दें:\n1. **नंबर** क्या था?\n2. उन्होंने कौन बनकर बात की (पुलिस/बैंक/बिजली/रिश्तेदार)?\n3. क्या **वीडियो कॉल**, **गोपनीयता**, या **`*401*`** डायल करने को कहा?"
                    if is_hi
                    else "No problem! Share these 3 quick details:\n1. What was the **caller number**?\n2. Who did they claim to be (Police/CBI, Bank, Utility, Courier, or relative)?\n3. Did they demand **secrecy**, a **video call**, or dialing **`*401*`**?"
                )
                return result(
                    msg, tone="curious",
                    suggested_replies=(["पुलिस बनकर वीडियो कॉल की", "परिवार को बताने से मना किया"] if is_hi else ["Pretended to be Police/CBI", "Asked to keep it secret", "Asked to dial *401*"]),
                    next_enquiry={"flow": "scam_enquiry", "step": "awaiting_artifact", "category": "call_script", "slots": slots},
                )

            if _has_scannable_payload(raw, raw) or len(raw) >= 18:
                res, ex_list, summary, meta = _run_artifact_inspection(db, raw, client_ip, is_hi)
                executed.extend(ex_list)
                refresh_needed = True
                actions.append({"type": "navigate", "mode": "raksha"})
                reply_txt, chips, next_st = _ask_scam_impact_followup(summary, res["verdict"], meta, is_hi)
                return result(reply_txt, data=res, tone="alert" if res["verdict"] == "Scam" else "curious", suggested_replies=chips, next_enquiry=next_st)

            return result(
                "कृपया पूरा **लिंक, SMS टेक्स्ट, UPI ID, या फ़ोन नंबर** भेजें ताकि मैं जांच कर सकूँ।"
                if is_hi
                else "Please paste the actual **link, SMS/WhatsApp text, UPI ID, caller number, or `.apk` name** so I can inspect it.",
                tone="curious",
                suggested_replies=(["सिर्फ़ फ़ोन कॉल आया था", "रद्द करें"] if is_hi else ["It was a phone call (no link)", "Cancel check"]),
                next_enquiry=pending,
            )

        if not breaks_out and flow == "hospital_enquiry":
            spec = "Obstetrics" if any(w in low for w in ("maternal", "pregnant", "obstetric", "delivery", "गर्भ")) else (
                "Orthopedics" if any(w in low for w in ("ortho", "trauma", "fracture", "accident", "चोट")) else "Cardiology"
            )
            bg_m = re.search(r"\b(AB[+-]|A[+-]|B[+-]|O[+-])\b", raw, re.I)
            bg = bg_m.group(1).upper() if bg_m else bundle["profile"]["blood_group"]
            ranked = recommend_hospital(bundle["hospital_beds"], specialty=spec, blood_group=bg, is_maternal=(spec == "Obstetrics"))
            best = ranked[0]
            actions.append({"type": "navigate", "mode": "referral"})
            executed.append(f"Matched hospital ({spec}, {bg})")
            return result(
                f"Best ready hospital for **{spec}** (Blood **{bg}**): **{best['hospital_name']}** — ETA {best['eta_minutes']} min, Ambulance {best['ambulance_unit']}. Readiness: {', '.join(best['reasons'])}.",
                data={"recommendations": ranked}, tone="warm",
                suggested_replies=[f"Reserve ICU bed at {best['hospital_name'].split()[0]}"],
            )

        if not breaks_out and flow == "vitals_enquiry":
            bp_m = re.search(r"\b(\d{2,3})\s*/\s*(\d{2,3})\b", raw)
            spo2_m = re.search(r"\bspo2\s*[:=]?\s*(\d{2,3})\b", low)
            sugar_m = re.search(r"\bsugar\s*[:=]?\s*(\d{2,3})\b", low)
            if not (bp_m or spo2_m or sugar_m):
                return result("Share your readings like **BP 140/88 SpO2 96 sugar 130** so I can check your risk zone.", tone="curious", next_enquiry=pending)
            sys_v = int(bp_m.group(1)) if bp_m else 128
            dia_v = int(bp_m.group(2)) if bp_m else 82
            spo2_v = int(spo2_m.group(1)) if spo2_m else 97
            sugar_v = int(sugar_m.group(1)) if sugar_m else 122
            zone = evaluate_recovery_vital(sys_v, dia_v, spo2_v, sugar_v, raw)
            vid = db.add_recovery_vital({"systolic": sys_v, "diastolic": dia_v, "spo2": spo2_v, "sugar": sugar_v, "escalation_zone": zone, "symptom_note": "Logged via Raksha Mitra"})
            db.log_audit("ASSISTANT_RECOVERY", f"LOG_VITALS_{zone}", f"vital_{vid}", client_ip, "OK")
            refresh_needed = True
            actions.append({"type": "navigate", "mode": "recovery"})
            executed.append(f"Logged vitals ({zone})")
            return result(f"Logged **BP {sys_v}/{dia_v}**, **SpO2 {spo2_v}%**, **Sugar {sugar_v}** → Zone: **{zone}**.", tone="alert" if zone == "RED" else "reassuring")

    # 4. Direct Scam Actions & Scam Enquiry Entry
    if not is_question and re.search(r"\b(block|quarantine)\b\s+([^\s,;]+)", low):
        m_blk = re.search(r"\b(?:block|quarantine)\b\s+(?:number|domain|url|upi|apk|sender)?\s*([^\s,;]+)", raw, re.I)
        target = m_blk.group(1).strip() if m_blk else ""
        if target and target.lower() not in ("list", "blocklist", "threat", "scammer", "this", "number", "a"):
            itype = "UPI ID" if "@" in target else ("APK / File" if target.lower().endswith(".apk") else ("Domain / URL" if "." in target and not target.lstrip("+").replace("-", "").isdigit() else "Phone Number"))
            item = db.add_blocklist_item(itype, target, reason="Blocked via Raksha Mitra", added_by="Raksha Mitra")
            db.log_audit("ASSISTANT_SHIELD", "ADD_BLOCKLIST_ITEM", item["normalized_value"][:40], client_ip, "BLOCKED")
            refresh_needed = True
            actions.append({"type": "navigate", "mode": "raksha"})
            executed.append(f"Quarantined {item['indicator_value']}")
            return result(f"Quarantined **'{item['indicator_value']}'** ({itype}) to your Personal Blocklist.", data=item, tone="reassuring")

    scam_topic_match = bool(re.search(
        r"\b(scam|fraud|phish|fake|suspicious|check sms|check link|check message|verify link|digital arrest|kyc|anydesk|teamviewer|e-?challan|challan|electricity|bijli|lottery|cashback|telegram|courier|parcel|voice clone|deepfake|401|21\*|apk|upi)\b|स्कैम|धोखा|ठगी|फर्जी|संदिग्ध",
        low,
    ))
    arts = _extract_artifact(raw)
    has_direct_artifact = any(arts.values())
    stripped_payload = re.sub(
        r"^(?:check|scan|classify|verify|audit|inspect|screen)\s+(?:if\s+)?(?:this\s+)?(?:message|sms|link|url|text|upi|caller|number|apk|scam)?\s*(?:is\s+a\s+scam)?\s*[:\-]?\s*",
        "", raw, flags=re.I,
    ).strip()

    if (scam_topic_match and not re.match(r"^(?:what is|explain|define|how does)\b", low)) or has_direct_artifact:
        if has_direct_artifact or _has_scannable_payload(raw, stripped_payload):
            scan_target = stripped_payload if (stripped_payload and (has_direct_artifact or len(stripped_payload) >= 24)) else raw
            res, ex_list, summary, meta = _run_artifact_inspection(db, scan_target, client_ip, is_hi)
            executed.extend(ex_list)
            refresh_needed = True
            actions.append({"type": "navigate", "mode": "raksha"})
            reply_txt, chips, next_st = _ask_scam_impact_followup(summary, res["verdict"], meta, is_hi)
            return result(reply_txt, data=res, tone="alert" if res["verdict"] == "Scam" else "curious", suggested_replies=chips, next_enquiry=next_st)
        cat, en_hint, hi_hint = _detect_scam_category(low)
        msg, chips, st = _ask_scam_material_prompt(cat, en_hint, hi_hint, is_hi)
        return result(msg, tone="alert" if cat != "general" else "curious", suggested_replies=chips, next_enquiry=st)

    # 5. Hospital, Referral, Monitor, Recovery & Security Actions
    if not is_question and re.search(r"\b(file|report|mark)\b.*\b1930\b", low):
        unfiled = [s for s in bundle["scam_scans"] if s["verdict"] != "Likely Safe" and not s["reported_1930"]]
        if not unfiled:
            return result("All flagged scam cases are already reported to 1930.", tone="reassuring")
        ack_m = re.search(r"\b(ACK[-\w]+)\b", raw, re.I)
        utr_m = re.search(r"\b(\d{10,16})\b", raw)
        db.mark_scam_reported(unfiled[0]["id"], ack_number=ack_m.group(1) if ack_m else "", utr=utr_m.group(1) if utr_m else "")
        db.log_audit("ASSISTANT_SCAM", "FILE_1930_REPORT", unfiled[0]["case_id"], client_ip, "OK")
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "raksha"})
        executed.append(f"Filed {unfiled[0]['case_id']} to 1930")
        return result(f"Saved the 1930 filing status for Case `{unfiled[0]['case_id']}`.", tone="reassuring")

    if re.search(r"\b(recommend|find|best|nearest|need)\b.*\bhospital\b|अस्पताल", low):
        has_spec = any(w in low for w in ("cardio", "heart", "maternal", "pregnant", "obstetric", "ortho", "trauma", "fracture", "गर्भ", "हार्ट", "हड्डी"))
        if not has_spec and not re.search(r"\b(AB[+-]|A[+-]|B[+-]|O[+-])\b", raw, re.I):
            return result(
                "कृपया बताएँ: समस्या क्या है (हार्ट, चोट/ट्रॉमा, गर्भावस्था) और मरीज़ का ब्लड ग्रुप क्या है?"
                if is_hi
                else "Just two quick details so I can rank the best-ready hospital:\n1. What care is needed (Cardiology, Trauma/Ortho, Maternal/EmOC, or General)?\n2. What is the patient's blood group?",
                tone="curious",
                suggested_replies=(["हार्ट / कार्डियोलॉजी", "एक्सीडेंट / ट्रॉमा", "गर्भावस्था / मैटरनिटी"] if is_hi else ["Cardiology / Heart", "Accident / Trauma", "Maternal / Pregnancy"]),
                next_enquiry={"flow": "hospital_enquiry", "step": "awaiting_details", "slots": {}},
            )
        spec = "Obstetrics" if any(w in low for w in ("maternal", "pregnant", "obstetric", "गर्भ")) else ("Orthopedics" if any(w in low for w in ("ortho", "trauma", "fracture", "चोट")) else "Cardiology")
        bg_m = re.search(r"\b(AB[+-]|A[+-]|B[+-]|O[+-])\b", raw, re.I)
        bg = bg_m.group(1).upper() if bg_m else bundle["profile"]["blood_group"]
        ranked = recommend_hospital(bundle["hospital_beds"], specialty=spec, blood_group=bg, is_maternal=(spec == "Obstetrics"))
        best = ranked[0]
        actions.append({"type": "navigate", "mode": "referral"})
        executed.append(f"Ranked hospitals for {spec} ({bg})")
        return result(
            f"Best match for **{spec}** (Blood **{bg}**): **{best['hospital_name']}** — ETA {best['eta_minutes']} min, Ambulance {best['ambulance_unit']}. Readiness: {', '.join(best['reasons'])}.",
            data={"recommendations": ranked}, tone="warm",
            suggested_replies=[f"Reserve ICU bed at {best['hospital_name'].split()[0]}"],
        )

    if not is_question and re.search(r"\b(reserve|lock)\b.*\bbed\b", low):
        ref_m = re.search(r"\b(RCL-\d{4})\b", raw, re.I)
        code = ref_m.group(1).upper() if ref_m else (bundle["referrals"][0]["referral_code"] if bundle["referrals"] else "")
        if not code:
            return result("No referral code found yet. Create a referral first.", tone="curious")
        hosp_name = next((h["hospital_name"] for h in bundle["hospital_beds"] if h["hospital_name"].lower().split()[0] in low), bundle["hospital_beds"][0]["hospital_name"])
        bed_type = "Maternity / NICU Bed" if "matern" in low else ("Oxygen / HDU Bed" if "oxygen" in low or "hdu" in low else ("Trauma / Ortho Bed" if "trauma" in low else "ICU / CCU Bed"))
        lock = db.reserve_bed_and_ambulance(code, hosp_name, bed_type)
        if lock is None:
            return result(f"No {bed_type} currently open at {hosp_name}.", tone="alert")
        db.log_audit("ASSISTANT_108", "LOCK_BED_AND_AMBULANCE", f"{code}@{hosp_name}", client_ip, "LOCKED")
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "referral"})
        executed.append(f"Locked {bed_type} at {hosp_name}")
        return result(f"Locked **{bed_type}** for `{code}` at **{hosp_name}** (30-min hold) and dispatched 108 unit **{lock['ambulance_unit']}** (ETA {lock['eta_minutes']}m).", data=lock, tone="reassuring")

    if re.search(r"\b(RCL-\d{4})\b", raw, re.I):
        code = re.search(r"\b(RCL-\d{4})\b", raw, re.I).group(1).upper()
        ref = db.get_referral_by_code(code)
        if ref:
            actions.append({"type": "navigate", "mode": "referral"})
            executed.append(f"Loaded referral {code}")
            return result(f"Referral **`{code}`**: {ref['patient_name']} ({ref['patient_age']}y, {ref['blood_group']}) — {ref['urgency']} (MEWS {ref['mews_score']}). Status: **{ref['status']}** | {ref['from_clinic']} → {ref['to_hospital']}.", data=ref, tone="warm")

    if "|" in raw and raw.upper().startswith("RCL-"):
        decoded = decode_sms_token(raw)
        actions.append({"type": "navigate", "mode": "referral"})
        executed.append(f"Decoded SMS token {decoded['referral_code']}")
        return result(f"Decoded 2G SMS Handoff `{decoded['referral_code']}`: {decoded['patient_summary']} ({decoded['blood_group']}), BP {decoded['bp']}, SpO2 {decoded['spo2']}%.", data=decoded, tone="warm")

    if not is_question and re.search(r"\b(send|push)\b.*\b(heartbeat|ping|location ping)\b", low):
        actions.extend([{"type": "send_ping"}, {"type": "navigate", "mode": "monitor"}])
        executed.append("Triggered live telemetry ping")
        return result("Sending live battery, network, and GPS heartbeat now.", tone="warm")

    if not is_question and re.search(r"\b(log|record|save)\b.*\b(vitals|bp|blood pressure|spo2|sugar)\b", low):
        bp_m = re.search(r"\b(\d{2,3})\s*/\s*(\d{2,3})\b", raw)
        spo2_m = re.search(r"\bspo2\s*[:=]?\s*(\d{2,3})\b", low)
        sugar_m = re.search(r"\bsugar\s*[:=]?\s*(\d{2,3})\b", low)
        if not (bp_m or spo2_m or sugar_m):
            return result("Share readings like `BP 134/82 SpO2 97 sugar 120` and I'll log and classify them.", tone="curious", next_enquiry={"flow": "vitals_enquiry", "step": "awaiting_readings", "slots": {}})
        sys_v = int(bp_m.group(1)) if bp_m else 128
        dia_v = int(bp_m.group(2)) if bp_m else 82
        spo2_v = int(spo2_m.group(1)) if spo2_m else 97
        sugar_v = int(sugar_m.group(1)) if sugar_m else 122
        zone = evaluate_recovery_vital(sys_v, dia_v, spo2_v, sugar_v, raw)
        vid = db.add_recovery_vital({"systolic": sys_v, "diastolic": dia_v, "spo2": spo2_v, "sugar": sugar_v, "escalation_zone": zone, "symptom_note": "Logged via Raksha Mitra"})
        db.log_audit("ASSISTANT_RECOVERY", f"LOG_VITALS_{zone}", f"vital_{vid}", client_ip, "OK")
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "recovery"})
        executed.append(f"Logged vitals ({zone})")
        return result(f"Saved **BP {sys_v}/{dia_v}**, **SpO2 {spo2_v}%**, **Sugar {sugar_v} mg/dL** → Zone: **{zone}**.", tone="alert" if zone == "RED" else "reassuring")

    if not is_question and re.search(r"\b(log|mark)\b.*\b(taken|missed)\b", low):
        plan = bundle["recovery_plans"][0] if bundle["recovery_plans"] else None
        if not plan:
            return result("No active recovery plan yet.", tone="warm")
        med_name = next((m["name"] for m in plan["medications"] if m["name"].split()[0].lower() in low), plan["medications"][0]["name"])
        status_val = "missed" if "missed" in low else "taken"
        lid = db.log_recovery_dose(plan["id"], med_name, status_val, "Raksha Mitra (Tier 3)", 3, reason="")
        db.log_audit("ASSISTANT_RECOVERY", "LOG_RECOVERY_DOSE", med_name, client_ip, "OK")
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "recovery"})
        executed.append(f"Logged {med_name} ({status_val})")
        return result(f"Logged **{med_name}** as **{status_val.upper()}**.", data={"id": lid}, tone="reassuring")

    if not is_question and re.search(r"\bparse discharge\b", low):
        txt = re.sub(r"^.*?parse discharge\s*[:\-]?\s*", "", raw, flags=re.I).strip() or "Diagnosis: Recovery\nNEW: Tab Clopidogrel 75mg OD morning"
        draft = parse_discharge_summary(txt, bundle["profile"]["full_name"])
        actions.append({"type": "navigate", "mode": "recovery"})
        executed.append(f"Parsed {len(draft['medications'])} medication(s)")
        return result(f"Parsed discharge summary for **{draft['diagnosis']}** ({len(draft['medications'])} medication(s), {len(draft['red_flags'])} red flag(s)).", data=draft, tone="warm")

    if not is_question and re.search(r"\b(verify|check)\b.*\b(audit|chain|hash|tamper)\b", low):
        chain = db.verify_audit_chain()
        db.log_audit("ASSISTANT_SEC", "VERIFY_AUDIT_CHAIN", "audit_logs", client_ip, "VALID" if chain["valid"] else "TAMPERED")
        refresh_needed = True
        actions.append({"type": "navigate", "mode": "security"})
        executed.append(f"Verified Audit Chain ({chain['checked_entries']} entries)")
        return result(f"SHA-256 Audit Chain Integrity: **{'TAMPER-FREE VERIFIED' if chain['valid'] else 'ALERT'}** ({chain['checked_entries']} entries).", data=chain, tone="reassuring" if chain["valid"] else "alert")

    if not is_question and re.search(r"\bcreate\b.*\b(private space|family space|workspace)\b", low):
        name_m = re.search(r"\bfor\s+([A-Za-z ]{2,40})", raw, re.I)
        elder_name = name_m.group(1).strip() if name_m else ""
        code = f"FAM-{secrets.randbelow(9000) + 1000}"
        ws_db = get_database_for_space(code, db)
        if elder_name:
            ws_db.update_profile({"full_name": elder_name})
        ws_db.log_audit("ASSISTANT_ADMIN", "CREATE_PRIVATE_SPACE", code, client_ip, "OK")
        actions.append({"type": "switch_space", "space_id": code})
        executed.append(f"Created workspace {code}")
        return result(f"Created isolated workspace **`{code}`**{' for ' + elder_name if elder_name else ''}!", data={"workspace_id": code}, tone="reassuring")

    if not is_question and re.search(r"\breset demo\b", low):
        db.reset_demo_data()
        refresh_needed = True
        executed.append("Reset demo data")
        return result("Workspace demo data reset cleanly.", tone="warm")

    for mode, pat in (
        ("raksha", r"\b(open|go to|show|navigate)\b.*\b(raksha|sos|first aid|blocklist)\b"),
        ("monitor", r"\b(open|go to|show|navigate)\b.*\b(monitor|telemetry|live)\b"),
        ("referral", r"\b(open|go to|show|navigate)\b.*\b(referral|beds|sbar|clinic|108)\b"),
        ("recovery", r"\b(open|go to|show|navigate)\b.*\b(recovery|meds|medication|discharge|tiers)\b"),
        ("emergency", r"\b(open|go to|show|navigate)\b.*\b(ice|fhir|medical id|emergency id)\b"),
        ("security", r"\b(open|go to|show|navigate)\b.*\b(security|waf|audit|vault|firewall)\b"),
        ("home", r"\b(open|go to|show|navigate)\b.*\b(home|dashboard|start)\b"),
    ):
        if re.search(pat, low):
            actions.append({"type": "navigate", "mode": mode})
            executed.append(f"Opened {APP_FEATURE_GUIDE[mode]['title']}")
            return result(f"Opened **{APP_FEATURE_GUIDE[mode]['title']}**.\n{APP_FEATURE_GUIDE[mode]['summary']}", tone="warm")

    if re.match(r"^(?:hi|hello|hey|namaste|नमस्ते|हेलो)\b", low) and len(raw) < 28:
        return result(
            "नमस्ते! मैं रक्षा मित्र AI हूँ। आप मुझसे दुनिया के किसी भी विषय पर सवाल पूछ सकती हैं, संदिग्ध लिंक/मैसेज की जांच करवा सकती हैं, मौसम या करेंसी जान सकती हैं, या वॉइस-गाइडेड टूर शुरू कर सकती हैं।"
            if is_hi
            else "Hello! I'm **Raksha Mitra AI**. Ask me anything — from world knowledge, live weather, currency, and medicines to checking suspicious scams, finding hospitals, or starting a voice-guided app tour!",
            tone="warm",
            suggested_replies=(["संदिग्ध मैसेज जांचें", "गाइड टूर शुरू करें", "मेरा स्टेटस बताएँ"] if is_hi else ["Check a suspicious message", "Weather in Delhi today", "Start guided tour"]),
        )

    if re.search(r"\b(my status|workspace status|summary|overview|brief me)\b", low) and "feature" not in low:
        return result(_build_status_brief(db, bundle, is_hi=is_hi), tone="warm")

    if re.search(r"\b(what can you do|all features|capabilities|how does this app work)\b", low):
        sections = "\n".join(f"• **{v['title']}:** {v['summary']}" for v in APP_FEATURE_GUIDE.values())
        return result(
            "I'm **Raksha Mitra AI** — a web-grounded global assistant integrated directly inside RakshaCareLink. I answer general world questions, check live weather/currency/drug labels/math, run voice-guided tours, investigate scams step by step, and execute live app actions:\n\n" + sections,
            tone="warm",
            suggested_replies=["Start guided tour", "Check a suspicious message", "100 USD to INR"],
        )

    # 6. Universal World-Knowledge Engine (ANY question in the world!)
    base_parts: list[str] = []
    for title, summ in _match_app_knowledge(low):
        base_parts.append(f"**[{title}]** {summ}")
    for title, desc in _match_curated_domain(low):
        base_parts.append(f"**[{title}]** {desc}")
    if any(w in low for w in ("first aid", "heart attack", "stroke check", "low blood sugar", "severe bleeding")):
        for fa in OFFLINE_FIRST_AID:
            if any(tok in low for tok in fa["title"].lower().split() if len(tok) > 3):
                base_parts.append(f"**[First-Aid: {fa['title']}]** " + " ".join(fa["steps"]))
                break

    world_res = (
        search_world_knowledge(raw, is_hi=is_hi)
        if allow_web
        else {"found": False, "snippets": [], "citations": [], "sources_used": [], "direct_calc": False}
    )

    reply_text, merged_cites, used_sources = _synthesize_world_answer(raw, history, base_parts, world_res, bundle, is_hi)
    citations.extend(merged_cites)
    sources_used.extend(used_sources)
    if used_sources:
        executed.append(f"Sources: {', '.join(used_sources[:2])}")

    return result(
        reply_text,
        data={"sources_used": sources_used, "web_hit": bool(world_res.get("found"))},
        tone="warm",
        suggested_replies=(["और विस्तार से समझाएँ", "हिन्दी/English बदलें"] if is_hi else ["Explain more simply", "Check a suspicious message"]),
    )