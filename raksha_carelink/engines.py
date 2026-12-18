"""Fraud, caller/APK guards, maternal-trauma triage, smart hospital routing, MEWS, FHIR R4, and recovery vitals engines."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from .knowledge_base import (
    SCAM_PATTERNS,
    SPOOF_CALL_PREFIXES,
    SPOOF_KEYWORDS,
    SUSPICIOUS_TLDS,
    TELEMARKETER_PREFIXES,
    TRAI_VERIFIED_SUFFIXES,
    URL_SHORTENERS,
)


def extract_first_url(text: str) -> str:
    m = re.search(r"(https?://[^\s]+|www\.[^\s]+)", text, re.I)
    return m.group(1) if m else ""


def inspect_url(url: str) -> tuple[int, list[str]]:
    if not url:
        return 0, []
    normalized = url if url.lower().startswith("http") else f"http://{url}"
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    score = 0
    flags: list[str] = []

    if normalized.startswith("http://"):
        score += 14
        flags.append("Unencrypted HTTP Link (Not HTTPS)")
    if "xn--" in host or not host.isascii():
        score += 34
        flags.append("Internationalized Homograph / Punycode Spoof Domain")
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 28
        flags.append(f"High-Risk Unverified Domain Extension ({host})")
    if any(short in host for short in URL_SHORTENERS):
        score += 25
        flags.append("Hidden Shortened URL Redirect")
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
        score += 35
        flags.append("Raw IP Address Link Instead of Official Domain")
    if any(k in host for k in SPOOF_KEYWORDS) and not host.endswith(".gov.in") and not host.endswith(".co.in"):
        score += 32
        flags.append(f"Lookalike Official Brand/Gov Impersonation ({host})")
    if url.lower().strip().endswith(".apk"):
        score += 50
        flags.append("Direct Android .apk Download Link (OTP Stealer Risk)")

    return score, flags


def inspect_caller_or_apk(identifier: str, context: str = "") -> dict[str, Any]:
    """Screen a caller phone number, SMS header, UPI handle, or downloaded filename (.apk)."""
    raw = identifier.strip()
    low = f"{raw} {context}".lower()
    score = 0
    flags: list[str] = []

    # 1. Malicious .apk sideload check
    if ".apk" in low:
        score += 75
        flags.append("Malicious Android .apk Sideloading Risk")
        if any(k in low for k in ("kyc", "sbi", "hdfc", "pm", "kisan", "rto", "challan", "electricity", "wedding", "bill")):
            score += 20
            flags.append("Disguised Gov/Bank/Utility APK Bait")

    # 2. International spoofed police/official numbers
    compact = re.sub(r"[\s\-()]", "", raw)
    if any(compact.startswith(p) for p in SPOOF_CALL_PREFIXES):
        score += 55
        flags.append("Foreign / Spoofed Country Prefix Mimicking Local Authority")
    elif any(compact.startswith(p.replace("-", "")) for p in TELEMARKETER_PREFIXES):
        score += 28
        flags.append("140 Bulk Telemarketing / Unsolicited Number")

    # 3. TRAI SMS Header check (e.g. AD-SBIINB-S)
    upper_id = raw.upper()
    if re.match(r"^[A-Z]{2}-[A-Z0-9]{4,8}-([GSTP])$", upper_id):
        if upper_id.endswith(TRAI_VERIFIED_SUFFIXES):
            flags.append("TRAI Verified Gov/Service/Transactional SMS Header")
        else:
            score += 25
            flags.append("Promotional (-P) SMS Header — Do Not Trust Urgent Claims")

    # 4. Suspicious UPI handle / collect lure
    if "@" in raw and "receive" in low:
        score += 45
        flags.append("UPI 'Enter PIN to Receive Money' Collect Trap")

    for pattern, weight, label in SCAM_PATTERNS:
        if re.search(pattern, low):
            score += weight
            flags.append(label)

    score = min(100, score)
    if score >= 55:
        verdict = "Scam"
        guidance = "BLOCK IMMEDIATELY: High-risk spoof caller, UPI collect trap, or malicious .apk file. Never install .apk files from chats."
        hindi = "तुरंत ब्लॉक करें: यह नकली कॉल, UPI जाल या खतरनाक .apk फाइल है। व्हाट्सएप से आई कोई भी .apk फाइल इंस्टॉल न करें।"
    elif score >= 22:
        verdict = "Verify"
        guidance = "VERIFY FIRST: Unverified promotional or suspicious caller. Hang up and dial the official printed helpline yourself."
        hindi = "पहले पुष्टि करें: अज्ञात नंबर पर भरोसा न करें; फोन काटकर बैंक या विभाग के आधिकारिक नंबर पर खुद कॉल करें।"
    else:
        verdict = "Likely Safe"
        guidance = "No high-risk caller spoof or sideloading trap detected. Still never share OTPs or PINs."
        hindi = "कोई बड़ा खतरा नहीं दिखा, लेकिन फिर भी कभी किसी को OTP या PIN न बताएं।"

    return {
        "identifier": raw,
        "verdict": verdict,
        "risk_score": score,
        "indicators": list(dict.fromkeys(flags)) or ["No spoofed prefix or .apk indicators found"],
        "plain_explanation": guidance,
        "hindi_explanation": hindi,
    }


def classify_scam_input(
    input_type: str,
    content: str,
    url_hint: str = "",
    screenshot_preview: str = "",
) -> dict[str, Any]:
    combined = f"{content} {url_hint}".strip()
    low = combined.lower()
    score = 0
    indicators: list[str] = []

    for pattern, weight, label in SCAM_PATTERNS:
        if re.search(pattern, low):
            score += weight
            indicators.append(label)

    extracted_url = url_hint.strip() or extract_first_url(combined)
    url_score, url_flags = inspect_url(extracted_url)
    score += url_score
    indicators.extend(url_flags)

    unique_indicators = list(dict.fromkeys(indicators))
    score = min(100, score)

    if score >= 55:
        verdict = "Scam"
        plain = (
            "SCAM DETECTED: High risk of digital fraud. Do NOT tap links, install .apk files, share OTPs/PINs, or use screen-share apps. "
            "Call India's 1930 Cyber Helpline immediately if any payment or credential was shared."
        )
        hindi = (
            "सावधान (धोखाधड़ी): यह संदेश या लिंक खतरनाक है। कोई OTP, PIN, .apk फाइल या लिंक साझा न करें। "
            "पैसे कटने या धमकी मिलने पर तुरंत 1930 साइबर हेल्पलाइन पर कॉल करें।"
        )
    elif score >= 22:
        verdict = "Verify"
        plain = (
            "VERIFY CAREFULLY: Suspicious pressure or unverified sender found. Pause and confirm via official helpline "
            "or ask a trusted family caregiver before replying."
        )
        hindi = (
            "सत्यापन जरूरी: इस संदेश में संदिग्ध दबाव या अपुष्ट जानकारी है। "
            "जवाब देने से पहले परिवार के सदस्य या आधिकारिक नंबर से पुष्टि करें।"
        )
    else:
        verdict = "Likely Safe"
        plain = "LIKELY SAFE: No common scam links, OTP coercion, or urgency traps were detected."
        hindi = "सुरक्षित दिखता है: इसमें सामान्य धोखाधड़ी के संकेत या OTP मांगने वाले पैटर्न नहीं मिले।"

    if not unique_indicators:
        unique_indicators = ["No fraud, phishing, or urgency markers detected"]

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    report_summary = (
        f"1930 / Chakshu Incident Draft ({now_str}) | Channel: {input_type} | Verdict: {verdict} ({score}/100) | "
        f"URL: {extracted_url or 'None'} | Indicators: {', '.join(unique_indicators)} | "
        f"Excerpt: {content[:180].strip()}"
    )

    return {
        "input_type": input_type,
        "content": content.strip(),
        "extracted_url": extracted_url,
        "screenshot_preview": screenshot_preview,
        "verdict": verdict,
        "risk_score": score,
        "indicators": unique_indicators,
        "plain_explanation": plain,
        "hindi_explanation": hindi,
        "report_1930_summary": report_summary,
    }


def build_sos_sms_payload(profile: dict[str, Any], location_label: str, lat: float | None, lon: float | None) -> str:
    loc_part = f"{location_label}"
    if lat is not None and lon is not None:
        loc_part += f" (https://maps.google.com/?q={lat:.5f},{lon:.5f})"
    allergies = ", ".join(profile.get("allergies", [])) or "None"
    return (
        f"EMERGENCY SOS: {profile['full_name']} ({profile['age']}y, Blood {profile['blood_group']}) needs urgent help! "
        f"Loc: {loc_part} | Allergies: {allergies} | ABHA: {profile.get('abha_id', 'N/A')}"
    )


def compute_mews_score(bp: str, pulse: Any, spo2: Any) -> int:
    score = 0
    try:
        systolic = int(str(bp).split("/")[0].strip())
        if systolic <= 70 or systolic >= 200:
            score += 3
        elif systolic <= 80 or systolic >= 170:
            score += 2
        elif systolic <= 100:
            score += 1
    except (ValueError, IndexError):
        pass

    try:
        hr = int(float(str(pulse)))
        if hr <= 40 or hr >= 130:
            score += 3
        elif hr >= 111:
            score += 2
        elif hr <= 50 or hr >= 101:
            score += 1
    except ValueError:
        pass

    try:
        ox = int(float(str(spo2)))
        if ox < 90:
            score += 3
        elif ox < 94:
            score += 2
        elif ox < 96:
            score += 1
    except ValueError:
        pass

    return score


def evaluate_maternal_trauma(bp: str, pulse: Any, spo2: Any, situation: str) -> list[str]:
    """Specialized maternal-trauma clinical decision alerts for rural OB-GYN/trauma referrals."""
    alerts: list[str] = [
        "MATERNAL RESERVE WARNING: Pregnant patients can lose up to 35% of blood volume before showing classic hypotension — monitor tachycardia and fetal distress closely."
    ]
    try:
        parts = [int(x.strip()) for x in str(bp).split("/")[:2]]
        sys_bp = parts[0]
        dia_bp = parts[1] if len(parts) > 1 else 80
        if sys_bp >= 140 or dia_bp >= 90:
            alerts.append(
                f"PRE-ECLAMPSIA / ECLAMPSIA ALERT (BP {bp}): Urgent OB-GYN + Magnesium Sulfate seizure prophylaxis readiness required."
            )
    except (ValueError, IndexError):
        pass

    try:
        hr = int(float(str(pulse)))
        sys_bp = int(str(bp).split("/")[0].strip()) if "/" in str(bp) else 110
        if hr >= 110 or (sys_bp > 0 and hr / sys_bp >= 1.0):
            alerts.append(
                f"OCCULT HEMORRHAGE ALERT (Shock Index >= 1.0, HR {hr}): Verify compatible blood stock & O-negative availability at destination hospital."
            )
    except (ValueError, ZeroDivisionError):
        pass

    low_sit = situation.lower()
    if any(w in low_sit for w in ("bleed", "trauma", "fall", "abruptio", "uter", "seizure")):
        alerts.append("HIGH-RISK OBSTETRIC TRAUMA: Route strictly to a facility with operational EmOC + Surgical OT + Blood Bank.")

    return alerts


def recommend_hospital(
    hospitals: list[dict[str, Any]],
    specialty: str = "Emergency",
    blood_group: str = "O+",
    is_maternal: bool = False,
) -> list[dict[str, Any]]:
    """Rank destination hospitals dynamically using blood stock, EmOC/OT readiness, bed capacity & distance."""
    spec_low = specialty.lower()
    ranked: list[dict[str, Any]] = []

    for h in hospitals:
        score = 100.0 - float(h["distance_km"]) * 0.6
        reasons: list[str] = []
        disqualified = False

        stock = h.get("blood_stock", {})
        bg_units = int(stock.get(blood_group, 0))
        o_neg_units = int(stock.get("O-", 0))

        if is_maternal:
            if not h.get("emoc_ready") or int(h.get("maternity_avail", 0)) <= 0:
                disqualified = True
                reasons.append("No operational EmOC / Maternity bed")
            else:
                score += 25
                reasons.append("EmOC & OT ready")
            if bg_units + o_neg_units <= 0:
                disqualified = True
                reasons.append(f"Zero {blood_group} / O- blood units")
            else:
                reasons.append(f"Blood bank ready ({bg_units} {blood_group}, {o_neg_units} O-)")

        if "cardio" in spec_low or "icu" in spec_low:
            if int(h.get("icu_avail", 0)) > 0:
                score += 20
                reasons.append(f"{h['icu_avail']} ICU bed(s) open")
            else:
                disqualified = True
                reasons.append("0 ICU beds")
        elif "ortho" in spec_low or "trauma" in spec_low:
            if int(h.get("trauma_avail", 0)) > 0 and h.get("ot_ready"):
                score += 18
                reasons.append(f"{h['trauma_avail']} Trauma bed(s) + OT ready")
            else:
                disqualified = True
                reasons.append("Trauma / OT unavailable")

        if disqualified:
            score -= 200

        ranked.append(
            {
                "hospital_name": h["hospital_name"],
                "distance_km": h["distance_km"],
                "eta_minutes": h["eta_minutes"],
                "ambulance_unit": h["ambulance_unit"],
                "specialist_phone": h.get("specialist_phone", ""),
                "ready": not disqualified,
                "suitability_score": round(score, 1),
                "reasons": reasons or [f"{h['oxygen_avail']} Oxygen / {h['general_avail']} General beds open"],
            }
        )

    ranked.sort(key=lambda x: x["suitability_score"], reverse=True)
    return ranked


def build_referral_payload(data: dict[str, Any]) -> dict[str, Any]:
    vitals = {
        "bp": str(data.get("bp", "120/80")).strip(),
        "pulse": str(data.get("pulse", "80")).strip(),
        "spo2": str(data.get("spo2", "97")).strip(),
        "temp": str(data.get("temp", "98.6 F")).strip(),
        "glucose": str(data.get("glucose", "115 mg/dL")).strip(),
    }
    mews = compute_mews_score(vitals["bp"], vitals["pulse"], vitals["spo2"])
    is_maternal = bool(data.get("is_maternal", False))
    maternal_alerts = (
        evaluate_maternal_trauma(vitals["bp"], vitals["pulse"], vitals["spo2"], str(data["sbar_situation"]))
        if is_maternal
        else []
    )

    raw_meds = data.get("given_treatments", [])
    if isinstance(raw_meds, str):
        given_treatments = [m.strip() for m in raw_meds.split(",") if m.strip()]
    else:
        given_treatments = [str(m).strip() for m in raw_meds if str(m).strip()]

    urgency = str(data.get("urgency", "")).upper()
    if not urgency:
        urgency = "CRITICAL" if (mews >= 4 or (is_maternal and len(maternal_alerts) >= 2)) else ("PRIORITY" if mews >= 2 else "ROUTINE")
    urg_short = "CRIT" if urgency == "CRITICAL" else ("PRIO" if urgency == "PRIORITY" else "ROUT")
    pname_short = re.sub(r"[^A-Za-z]", "", str(data["patient_name"]))[:10]
    meds_short = ",".join(re.sub(r"\s+", "", m)[:16] for m in given_treatments[:3]) or "None"
    allergies = str(data.get("allergies", "None reported")).strip() or "None"
    spec_short = str(data.get("target_specialty", "ER")).split("/")[0].strip()[:12]

    sms_template = (
        f"{{CODE}}|{urg_short}|MEWS{mews}|{'MAT|' if is_maternal else ''}{pname_short}{data['patient_age']}|"
        f"{data.get('blood_group', 'O+')}|ALLERGY:{allergies[:24]}|"
        f"BP{vitals['bp']}|SPO2:{vitals['spo2']}|GIVEN:{meds_short}|TO:{spec_short}"
    )

    return {
        "patient_name": str(data["patient_name"]).strip(),
        "patient_age": int(data["patient_age"]),
        "patient_gender": str(data.get("patient_gender", "Female")).strip(),
        "abha_id": str(data.get("abha_id", "")).strip(),
        "hfr_from": str(data.get("hfr_from", "HFR-PHC-UP-0142")).strip(),
        "hpr_doctor": str(data.get("hpr_doctor", "HPR-DR-88120")).strip(),
        "pmjay_verified": bool(data.get("pmjay_verified", True)),
        "blood_group": str(data.get("blood_group", "O+")).strip(),
        "allergies": allergies,
        "from_clinic": str(data.get("from_clinic", "Rural PHC")).strip(),
        "to_hospital": str(data.get("to_hospital", "District Civil Hospital ER")).strip(),
        "target_specialty": str(data.get("target_specialty", "Emergency / Medicine")).strip(),
        "is_maternal": is_maternal,
        "urgency": urgency,
        "mews_score": mews,
        "maternal_alerts": maternal_alerts,
        "sbar_situation": str(data["sbar_situation"]).strip(),
        "sbar_background": str(data.get("sbar_background", "No chronic history logged")).strip(),
        "sbar_assessment": str(data.get("sbar_assessment", f"MEWS {mews} — Requires specialist triage")).strip(),
        "sbar_recommendation": str(data.get("sbar_recommendation", "Immediate ER assessment on arrival")).strip(),
        "vitals": vitals,
        "given_treatments": given_treatments,
        "sms_token_template": sms_template,
    }


def decode_sms_token(token: str) -> dict[str, Any]:
    parts = [p.strip() for p in token.strip().split("|") if p.strip()]
    parsed: dict[str, Any] = {
        "referral_code": parts[0] if parts else "",
        "urgency": "UNKNOWN",
        "mews_score": "",
        "is_maternal": False,
        "patient_summary": "Patient",
        "blood_group": "",
        "allergies": "",
        "bp": "",
        "spo2": "",
        "given_treatments": [],
        "target_specialty": "",
    }
    if len(parts) > 1:
        u = parts[1].upper()
        parsed["urgency"] = "CRITICAL" if "CRIT" in u else ("PRIORITY" if "PRIO" in u else "ROUTINE")
    idx = 2
    if len(parts) > idx and parts[idx].startswith("MEWS"):
        parsed["mews_score"] = parts[idx][4:]
        idx += 1
    if len(parts) > idx and parts[idx] == "MAT":
        parsed["is_maternal"] = True
        idx += 1
    if len(parts) > idx:
        parsed["patient_summary"] = parts[idx]
        idx += 1
    if len(parts) > idx:
        parsed["blood_group"] = parts[idx]
        idx += 1
    for p in parts[idx:]:
        if p.startswith("ALLERGY:"):
            parsed["allergies"] = p.split(":", 1)[1]
        elif p.startswith("BP"):
            parsed["bp"] = p[2:]
        elif p.startswith("SPO2:"):
            parsed["spo2"] = p.split(":", 1)[1]
        elif p.startswith("GIVEN:"):
            raw = p.split(":", 1)[1]
            parsed["given_treatments"] = [x for x in raw.split(",") if x and x != "None"]
        elif p.startswith("TO:"):
            parsed["target_specialty"] = p.split(":", 1)[1]
    return parsed


def build_fhir_r4_bundle(referral: dict[str, Any]) -> dict[str, Any]:
    patient_id = f"patient-{referral['referral_code'].lower()}"
    service_req_id = f"servicereq-{referral['referral_code'].lower()}"
    vitals = referral.get("vitals", {})

    entries: list[dict[str, Any]] = [
        {
            "fullUrl": f"urn:uuid:{patient_id}",
            "resource": {
                "resourceType": "Patient",
                "id": patient_id,
                "identifier": [
                    {"system": "https://abdm.gov.in/abha", "value": referral.get("abha_id") or "UNASSIGNED"}
                ],
                "name": [{"text": referral["patient_name"]}],
                "gender": referral.get("patient_gender", "unknown").lower(),
                "extension": [
                    {
                        "url": "https://rakshacarelink.org/fhir/StructureDefinition/blood-group",
                        "valueString": referral.get("blood_group", ""),
                    }
                ],
            },
        },
        {
            "fullUrl": f"urn:uuid:{service_req_id}",
            "resource": {
                "resourceType": "ServiceRequest",
                "id": service_req_id,
                "status": "active" if referral["status"] in ("Referred", "In Transit", "Arrived at ER") else "completed",
                "intent": "order",
                "priority": "stat" if referral["urgency"] == "CRITICAL" else "urgent",
                "category": [{"text": referral["target_specialty"]}],
                "subject": {"reference": f"urn:uuid:{patient_id}"},
                "requester": {"display": f"{referral['from_clinic']} ({referral.get('hfr_from', '')})"},
                "performer": [{"display": referral["to_hospital"]}],
                "reasonCode": [{"text": referral["sbar_situation"]}],
                "note": [
                    {"text": f"MEWS Score: {referral.get('mews_score', 0)}"},
                    {"text": f"SBAR Background: {referral['sbar_background']}"},
                    {"text": f"SBAR Assessment: {referral['sbar_assessment']}"},
                    {"text": f"SBAR Recommendation: {referral['sbar_recommendation']}"},
                ],
            },
        },
    ]

    for key, label in (("bp", "Blood Pressure"), ("spo2", "Oxygen Saturation (SpO2)"), ("pulse", "Heart Rate"), ("glucose", "Blood Glucose")):
        if vitals.get(key):
            entries.append(
                {
                    "fullUrl": f"urn:uuid:obs-{key}-{referral['referral_code'].lower()}",
                    "resource": {
                        "resourceType": "Observation",
                        "status": "final",
                        "code": {"text": label},
                        "subject": {"reference": f"urn:uuid:{patient_id}"},
                        "valueString": str(vitals[key]),
                    },
                }
            )

    for idx, med in enumerate(referral.get("given_treatments", []), start=1):
        entries.append(
            {
                "fullUrl": f"urn:uuid:medadmin-{idx}-{referral['referral_code'].lower()}",
                "resource": {
                    "resourceType": "MedicationAdministration",
                    "status": "completed",
                    "medicationCodeableConcept": {"text": med},
                    "subject": {"reference": f"urn:uuid:{patient_id}"},
                    "note": [{"text": f"Already administered at {referral['from_clinic']}"}],
                },
            }
        )

    return {
        "resourceType": "Bundle",
        "id": f"bundle-{referral['referral_code'].lower()}",
        "type": "collection",
        "timestamp": referral["updated_at"],
        "entry": entries,
    }


def compute_referral_metrics(referrals: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(referrals)
    closed = sum(1 for r in referrals if r["status"] in ("Arrived at ER", "Admitted / Treated", "Discharged Home"))
    nack_count = sum(1 for r in referrals if r["status"] == "Redirected / NACK")
    critical_active = sum(1 for r in referrals if r["urgency"] == "CRITICAL" and r["status"] in ("Referred", "In Transit"))

    now = datetime.now(timezone.utc)
    overdue_codes: list[str] = []
    for r in referrals:
        if r["status"] in ("Referred", "In Transit"):
            try:
                created = datetime.fromisoformat(r["created_at"])
                if (now - created).total_seconds() >= 60 * 60:
                    overdue_codes.append(r["referral_code"])
            except ValueError:
                pass

    return {
        "total": total,
        "closed_loop_count": closed,
        "closed_loop_pct": round((closed / total) * 100) if total else 100,
        "nack_count": nack_count,
        "critical_active": critical_active,
        "overdue_codes": overdue_codes,
    }


def parse_discharge_summary(raw_text: str, patient_name: str) -> dict[str, Any]:
    lines = [ln.strip() for ln in re.split(r"[\n;]+", raw_text) if ln.strip()]
    hospital = "District / City Hospital"
    diagnosis = "Post-Hospitalization Recovery"
    follow_up = ""
    medications: list[dict[str, str]] = []
    red_flags: list[str] = []

    for ln in lines:
        low = ln.lower()
        if low.startswith("hospital:"):
            hospital = ln.split(":", 1)[1].strip()
        elif low.startswith("diagnosis:"):
            diagnosis = ln.split(":", 1)[1].strip()
        elif low.startswith("follow-up:") or low.startswith("followup:"):
            follow_up = ln.split(":", 1)[1].strip()
        elif any(w in low for w in ("red flag", "warning", "return to er", "chest pain", "bleeding", "breathless")):
            red_flags.append(re.sub(r"^(?:red ?flags?|warnings?)\s*:\s*", "", ln, flags=re.I))
        elif re.search(r"\b\d+\s*(?:mg|mcg|ml)\b", low) or low.startswith(("tab", "cap", "inj", "rx", "stop")):
            clean_med = re.sub(r"^(?:tab\.?|cap\.?|rx\.?)\s*", "", ln, flags=re.I)
            reconcile = "CONTINUED"
            if any(w in low for w in ("stop", "discontinue", "hold")):
                reconcile = "DISCONTINUED"
            elif any(w in low for w in ("new", "start", "added")):
                reconcile = "NEWLY ADDED"
            elif any(w in low for w in ("increase", "change", "adjust")):
                reconcile = "DOSE CHANGED"

            slot = "STOPPED" if reconcile == "DISCONTINUED" else "Morning"
            if reconcile != "DISCONTINUED":
                if "night" in low or "hs" in low or "dinner" in low:
                    slot = "Morning & Night" if "morning" in low or "bd" in low else "Night"
                elif "bd" in low or "twice" in low:
                    slot = "Morning & Night"

            med_name_m = re.match(r"(?:stop\s+)?([A-Za-z0-9\- ]+?\d+\s*(?:mg|mcg|ml))", clean_med, re.I)
            name = med_name_m.group(1).strip() if med_name_m else clean_med[:40]
            medications.append({"name": name, "slot": slot, "instruction": clean_med, "reconcile": reconcile})

    if not red_flags:
        red_flags = ["Chest pain or severe dizziness", "Sudden breathlessness or unusual bleeding"]

    return {
        "patient_name": patient_name,
        "discharge_hospital": hospital,
        "diagnosis": diagnosis,
        "follow_up_date": follow_up or "Within 7 days",
        "medications": medications,
        "red_flags": red_flags,
    }


def evaluate_recovery_vital(systolic: int, diastolic: int, spo2: int, sugar: int, symptom_note: str = "") -> str:
    """Compute Green / Yellow / Red 3-tier escalation zone for post-discharge home monitoring."""
    low = symptom_note.lower()
    if (
        systolic >= 175
        or systolic <= 85
        or diastolic >= 105
        or spo2 < 91
        or sugar < 70
        or sugar >= 300
        or any(w in low for w in ("chest pain", "faint", "bleed", "breathless"))
    ):
        return "RED"
    if systolic >= 145 or diastolic >= 92 or spo2 < 95 or sugar >= 190:
        return "YELLOW"
    return "GREEN"


def compute_adherence_traffic_light(logs: list[dict[str, Any]]) -> dict[str, Any]:
    taken = sum(1 for l in logs if l["status"] == "taken")
    missed = sum(1 for l in logs if l["status"] == "missed")
    total = taken + missed
    pct = round((taken / total) * 100) if total else 100
    zone = "GREEN" if pct >= 85 else ("YELLOW" if pct >= 60 else "RED")
    return {"adherence_pct": pct, "zone": zone, "taken": taken, "missed": missed}
