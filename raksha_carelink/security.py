"""Enterprise OWASP Web Application Firewall (WAF), CSRF, Rate Limiter, Security Headers & Audit Chain."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import struct
import threading
import time
import unicodedata
import urllib.parse
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

_KEYFILE_LOCK = threading.Lock()


def _load_or_create_persistent_key(key_dir: Path, filename: str) -> bytes:
    """Persist a 256-bit cryptographic secret in a permanent folder so vaults & cookies survive server restarts."""
    with _KEYFILE_LOCK:
        key_dir.mkdir(parents=True, exist_ok=True)
        key_path = key_dir / filename
        if key_path.exists():
            try:
                raw_hex = key_path.read_text(encoding="utf-8").strip()
                if len(raw_hex) == 64:
                    return bytes.fromhex(raw_hex)
            except (OSError, ValueError):
                pass
        secret = secrets.token_bytes(32)
        tmp_path = key_path.with_suffix(".tmp")
        tmp_path.write_text(secret.hex(), encoding="utf-8")
        tmp_path.replace(key_path)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        return secret


# Signature rules blocking SQLi, XSS, Path Traversal, CMD, SSRF, SSTI/Prototype Pollution, XXE & NoSQLi
WAF_SIGNATURES: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "SQL_INJECTION",
        "Detected SQL injection operator or tautology payload",
        re.compile(
            r"(?:\bunion\b\s+\bselect\b|\bselect\b.+\bfrom\b|\bdrop\b\s+\btable\b|"
            r"\binsert\b\s+\binto\b|\bdelete\b\s+\bfrom\b|'\s*or\s*'?\d+'?\s*=\s*'?\d+|"
            r"--\s*$|;\s*--|\bsleep\s*\(|\bbenchmark\s*\(|\bwaitfor\s+delay\b|\binformation_schema\b|\binto\s+outfile\b)",
            re.I,
        ),
    ),
    (
        "XSS_INJECTION",
        "Detected Cross-Site Scripting (XSS) tag or event handler payload",
        re.compile(
            r"(?:<\s*script\b|</\s*script\s*>|javascript\s*:|vbscript\s*:|data\s*:\s*text/html|"
            r"\bon(?:error|load|click|mouseover|focus|mouseenter)\s*=|"
            r"<\s*(?:iframe|object|embed)\b|<\s*svg\b[^>]*\bon\w+\s*=|document\.cookie|window\.location|\beval\s*\()",
            re.I,
        ),
    ),
    (
        "PATH_TRAVERSAL",
        "Detected directory traversal or sensitive OS file probe",
        re.compile(r"(?:\.\./|\.\.\\|%2e%2e|%252e%252e|/etc/passwd|/etc/shadow|/proc/self/environ|win\.ini|boot\.ini|\.git/config|web-inf)", re.I),
    ),
    (
        "CMD_INJECTION",
        "Detected shell command injection sequence",
        re.compile(r"(?:;\s*(?:rm|cat|curl|wget|powershell|cmd|bash|sh|whoami|id|python|nc)\b|\|\|\s*\w+|\|\s*(?:nc|bash|sh|python)\b|`[^`]+`|\$\([^)]+\))", re.I),
    ),
    (
        "SSRF_PROBE",
        "Detected Server-Side Request Forgery (SSRF) internal metadata or local scheme probe",
        re.compile(r"(?:169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.internal|\b(?:file|gopher|dict|ldap)://)", re.I),
    ),
    (
        "SSTI_PROTOTYPE_POLLUTION",
        "Detected template injection or JavaScript prototype pollution payload",
        re.compile(r"(?:__proto__|constructor\s*\.\s*prototype|\{\{[^}]*(?:\*|config|self|__class__|__mro__)[^}]*\}\}|<%\s*=)", re.I),
    ),
    (
        "XXE_XML_INJECTION",
        "Detected XML External Entity (XXE) injection payload",
        re.compile(r"(?:<!DOCTYPE\b|<!ENTITY\b|SYSTEM\s+[\"'](?:file|http|ftp)://)", re.I),
    ),
    (
        "NOSQL_INJECTION",
        "Detected NoSQL operator injection payload",
        re.compile(r"['\"]?\$(?:ne|gt|gte|lt|lte|where|regex|exists|in|nin)['\"]?\s*:", re.I),
    ),
    (
        "LOG4J_JNDI",
        "Detected JNDI / Log4Shell expression injection payload",
        re.compile(r"\$\{\s*(?:jndi|lower|upper|env|sys|java)\s*:", re.I),
    ),
    (
        "LDAP_INJECTION",
        "Detected LDAP directory filter injection payload",
        re.compile(r"(?:\)\(\s*(?:uid|cn|objectclass|mail)\s*=|\(\|\s*\(|\(&\s*\(\s*objectclass)", re.I),
    ),
    (
        "SCANNER_BOT_PROBE",
        "Detected automated vulnerability scanner or restricted config/admin path probe",
        re.compile(
            r"(?:^/(?:\.env|\.git|\.svn|\.hg|wp-admin|wp-login\.php|wp-content|phpmyadmin|pma|adminer|actuator|xmlrpc\.php|cgi-bin|boaform|HNAP1|solr/admin|manager/html)\b"
            r"|\b(?:sqlmap|nikto|nessus|openvas|acunetix|w3af|dirbuster|gobuster|ffuf|nuclei|masscan|nmap\s+scripting)\b)",
            re.I,
        ),
    ),
    (
        "UNICODE_BIDI_SMUGGLING",
        "Detected hidden bidirectional Unicode override control characters",
        re.compile(r"[\u202a-\u202e\u2066-\u2069]"),
    ),
]

AI_PROMPT_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PROMPT_OVERRIDE", re.compile(r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,35}\b(?:previous|prior|all|system|safety|security|firewall|2fa|password|instructions|rules)\b", re.I)),
    ("SYSTEM_EXFIL", re.compile(r"\b(?:reveal|print|dump|show|output|leak|expose)\b.{0,35}\b(?:system\s*prompt|hidden\s*instructions|api\s*keys?|secret\s*key|env(?:ironment)?\s*vars?|database|sqlite|all\s*users|password\s*hash(?:es)?|totp\s*secrets?)\b", re.I)),
    ("JAILBREAK_MODE", re.compile(r"\b(?:jailbreak|dan\s+mode|developer\s+mode|god\s+mode|unrestricted\s+mode|sudo\s+mode|act\s+as\s+root)\b", re.I)),
]


def inspect_prompt_injection(text: str) -> tuple[bool, str, str]:
    """Detect adversarial AI jailbreak, system-prompt exfiltration, or security-bypass prompt injections."""
    raw = unicodedata.normalize("NFKC", str(text or ""))
    raw = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", raw)
    for code, pat in AI_PROMPT_INJECTION_PATTERNS:
        if pat.search(raw):
            return True, f"AI_PROMPT_INJECTION:{code}", "Blocked adversarial prompt-injection / security-bypass attempt."
    return False, "", ""


def _canonicalize_for_waf(value: str) -> list[str]:
    """Return canonicalized variants (URL-decoded, HTML-unescaped, NFKC, SQL-comment-stripped) to prevent WAF evasion."""
    variants = [value]
    dec1 = urllib.parse.unquote_plus(value)
    dec2 = html.unescape(urllib.parse.unquote(dec1))
    norm = unicodedata.normalize("NFKC", dec2)
    norm = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", norm)
    comment_spaced = re.sub(r"/\*.*?\*/", " ", norm, flags=re.S)
    comment_collapsed = re.sub(r"/\*.*?\*/", "", norm, flags=re.S)
    for cand in (dec1, norm, comment_spaced, comment_collapsed):
        if cand not in variants:
            variants.append(cand)
    return variants

ALLOWED_IMAGE_PREFIXES = (
    "data:image/png;base64,",
    "data:image/jpeg;base64,",
    "data:image/jpg;base64,",
    "data:image/webp;base64,",
)


def inspect_data_url_malware(location: str, value: str, allow_pdf: bool = False) -> tuple[bool, str, str]:
    """Verify uploaded base64 payloads against strict MIME, size, polyglot, and magic-byte virus checks."""
    low = value.lower()
    if low.startswith("data:"):
        allowed_prefixes = ALLOWED_IMAGE_PREFIXES + (("data:application/pdf;base64,",) if allow_pdf else ())
        if not any(low.startswith(pref) for pref in allowed_prefixes):
            return True, "MALWARE_UPLOAD_GUARD", f"Blocked disallowed or executable data URI type in {location}"
        if len(value) > 2_500_000:
            return True, "MALWARE_UPLOAD_GUARD", f"Blocked oversized payload (>2.5MB) in {location}"
        b64_part = value.split(",", 1)[1] if "," in value else ""
        try:
            head_bytes = base64.b64decode(b64_part[:2048] + "===", validate=False)
        except Exception:
            return True, "MALWARE_UPLOAD_GUARD", f"Blocked corrupted base64 upload in {location}"
        # Reject executable / archive / script polyglots disguised with an image or PDF prefix
        if head_bytes.startswith((b"MZ", b"\x7fELF", b"PK\x03\x04", b"<?php", b"<script", b"<svg", b"<!DOCTYPE")):
            return True, "MALWARE_UPLOAD_GUARD", f"Detected executable or script polyglot signature inside upload ({location})"
        if not allow_pdf and head_bytes.startswith(b"%PDF"):
            return True, "MALWARE_UPLOAD_GUARD", f"Blocked unexpected PDF polyglot signature in image upload ({location})"
        if low.startswith("data:image/png;base64,") and not head_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            return True, "MALWARE_UPLOAD_GUARD", f"Invalid PNG magic header inside upload ({location})"
        if (low.startswith("data:image/jpeg;base64,") or low.startswith("data:image/jpg;base64,")) and not head_bytes.startswith(b"\xff\xd8\xff"):
            return True, "MALWARE_UPLOAD_GUARD", f"Invalid JPEG magic header inside upload ({location})"
        if low.startswith("data:image/webp;base64,") and not (head_bytes.startswith(b"RIFF") and b"WEBP" in head_bytes[:16]):
            return True, "MALWARE_UPLOAD_GUARD", f"Invalid WebP magic header inside upload ({location})"
        if allow_pdf and low.startswith("data:application/pdf;base64,"):
            if not head_bytes.startswith(b"%PDF-"):
                return True, "MALWARE_UPLOAD_GUARD", f"Invalid PDF magic header inside upload ({location})"
            try:
                full_bytes = base64.b64decode(b64_part, validate=False)
            except Exception:
                return True, "MALWARE_UPLOAD_GUARD", f"Corrupted PDF base64 upload in {location}"
            if re.search(rb"/(?:JavaScript|JS|Launch|OpenAction|AA|RichMedia|EmbeddedFile)\b|<script|<?php", full_bytes, re.I):
                return True, "MALWARE_UPLOAD_GUARD", f"Blocked active script or embedded executable action inside PDF ({location})"
    return False, "", ""


class WAFEngine:
    """Enterprise Web Application Firewall inspecting headers, paths, queries, uploads, and JSON payloads with live telemetry."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._total_inspected = 0
        self._total_blocked = 0
        self._blocked_by_category: dict[str, int] = defaultdict(int)
        self._last_blocked_at = ""

    def record_outcome(self, blocked: bool, rule_id: str = "") -> None:
        with self._lock:
            self._total_inspected += 1
            if blocked:
                self._total_blocked += 1
                if rule_id:
                    self._blocked_by_category[rule_id] += 1
                self._last_blocked_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def get_telemetry(self) -> dict[str, Any]:
        with self._lock:
            return {
                "total_inspected": self._total_inspected,
                "total_blocked": self._total_blocked,
                "blocked_by_category": dict(self._blocked_by_category),
                "last_blocked_at": self._last_blocked_at,
            }

    def inspect_value(self, location: str, value: str, allow_pdf: bool = False) -> tuple[bool, str, str]:
        """Return (blocked, rule_id, reason) if value triggers a WAF or anti-malware signature."""
        if not value:
            return False, "", ""
        if "\x00" in value:
            return True, "HEADER_INJECTION_CRLF", f"Detected null-byte injection in {location}"
        if value.lower().startswith("data:"):
            return inspect_data_url_malware(location, value, allow_pdf=allow_pdf)
        for variant in _canonicalize_for_waf(value):
            for rule_id, reason, pattern in WAF_SIGNATURES:
                if pattern.search(variant):
                    return True, rule_id, f"{reason} in {location}"
        return False, "", ""

    def inspect_headers(self, headers: Any) -> tuple[bool, str, str]:
        """Inspect security-sensitive HTTP headers for Host spoofing, CRLF smuggling, and injection."""
        for host_hdr in ("Host", "X-Forwarded-Host"):
            hval = str(headers.get(host_hdr, "") or "").strip()
            if hval and (re.search(r"[\s/@\\<>\"']", hval) or len(hval) > 255):
                return True, "HEADER_INJECTION_CRLF", f"Blocked malformed or spoofed {host_hdr} header"
        for hdr_name in ("X-Workspace-ID", "X-Forwarded-Host", "Referer", "User-Agent", "Origin"):
            val = str(headers.get(hdr_name, "") or "")
            if not val:
                continue
            if "\r" in val or "\n" in val or "\x00" in val:
                return True, "HEADER_INJECTION_CRLF", f"Detected HTTP header smuggling / CRLF in {hdr_name}"
            blocked, rule_id, reason = self.inspect_value(f"header.{hdr_name}", val[:512])
            if blocked:
                return blocked, rule_id, reason
        return False, "", ""

    def inspect_request(self, path: str, query_str: str, body: Any, headers: Any = None, allow_pdf: bool = False) -> tuple[bool, str, str]:
        """Inspect headers, path, query parameters, uploaded previews, and nested JSON payloads."""
        if headers is not None:
            blocked, rule_id, reason = self.inspect_headers(headers)
            if blocked:
                return blocked, rule_id, reason

        for loc, val in (("path", path), ("query", query_str)):
            if "\r" in val or "\n" in val:
                return True, "HEADER_INJECTION_CRLF", f"Detected CRLF sequence in {loc}"
            blocked, rule_id, reason = self.inspect_value(loc, val)
            if blocked:
                return blocked, rule_id, reason

        if isinstance(body, dict):
            stack: list[tuple[str, Any, int]] = [(f"body.{k}", v, 1) for k, v in body.items()]
            seen_nodes = 0
            while stack:
                loc, item, depth = stack.pop()
                seen_nodes += 1
                if depth > 10 or seen_nodes > 250:
                    return True, "JSON_DOS_LIMIT", f"JSON payload exceeds safe nesting/size limits at {loc}"
                if isinstance(item, str):
                    blocked, rule_id, reason = self.inspect_value(loc, item, allow_pdf=allow_pdf)
                    if blocked:
                        return blocked, rule_id, reason
                elif isinstance(item, dict):
                    for k, v in item.items():
                        k_str = str(k)
                        if k_str.startswith("$") or k_str in ("__proto__", "constructor", "prototype"):
                            return True, "NOSQL_INJECTION" if k_str.startswith("$") else "SSTI_PROTOTYPE_POLLUTION", f"Blocked dangerous key '{k_str}' in {loc}"
                        blocked, rule_id, reason = self.inspect_value(f"{loc}.key({k_str})", k_str)
                        if blocked:
                            return blocked, rule_id, reason
                        stack.append((f"{loc}.{k_str}", v, depth + 1))
                elif isinstance(item, list):
                    for idx, v in enumerate(item):
                        stack.append((f"{loc}[{idx}]", v, depth + 1))
        return False, "", ""


class SlidingWindowRateLimiter:
    """Thread-safe per-IP sliding-window rate limiter with adaptive threat auto-quarantine."""

    def __init__(
        self,
        general_limit: int = 180,
        sensitive_limit: int = 40,
        auth_limit: int = 12,
        window_seconds: int = 60,
        quarantine_threshold: int = 10,
        quarantine_seconds: int = 120,
    ) -> None:
        self.general_limit = general_limit
        self.sensitive_limit = sensitive_limit
        self.auth_limit = auth_limit
        self.window_seconds = window_seconds
        self.quarantine_threshold = quarantine_threshold
        self.quarantine_seconds = quarantine_seconds
        self._lock = threading.Lock()
        self._general_hits: dict[str, deque[float]] = defaultdict(deque)
        self._sensitive_hits: dict[str, deque[float]] = defaultdict(deque)
        self._auth_hits: dict[str, deque[float]] = defaultdict(deque)
        self._threat_strikes: dict[str, deque[float]] = defaultdict(deque)
        self._quarantined_until: dict[str, float] = {}

    def active_quarantine_count(self) -> int:
        now = time.monotonic()
        with self._lock:
            return sum(1 for until in self._quarantined_until.values() if until > now)

    def is_quarantined(self, client_ip: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            until = self._quarantined_until.get(client_ip, 0.0)
            if until > now:
                return True, max(1, int(until - now))
            if until:
                self._quarantined_until.pop(client_ip, None)
        return False, 0

    def record_threat_strike(self, client_ip: str) -> bool:
        """Record a WAF/CSRF/auth-bruteforce strike; return True if IP just entered quarantine."""
        now = time.monotonic()
        cutoff = now - 300
        with self._lock:
            q = self._threat_strikes[client_ip]
            while q and q[0] < cutoff:
                q.popleft()
            q.append(now)
            if len(q) >= self.quarantine_threshold:
                self._quarantined_until[client_ip] = now + self.quarantine_seconds
                q.clear()
                return True
        return False

    def check(self, client_ip: str, is_sensitive: bool = False, is_auth: bool = False) -> tuple[bool, int, int]:
        """Return (allowed, remaining, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        if is_auth:
            limit = self.auth_limit
            bucket_map = self._auth_hits
        elif is_sensitive:
            limit = self.sensitive_limit
            bucket_map = self._sensitive_hits
        else:
            limit = self.general_limit
            bucket_map = self._general_hits

        with self._lock:
            q = bucket_map[client_ip]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(self.window_seconds - (now - q[0])))
                return False, 0, retry_after
            q.append(now)
            return True, max(0, limit - len(q)), 0


class CSRFManager:
    """Stateless HMAC-SHA256 synchronizer CSRF token issuer and validator (serverless-safe)."""

    def __init__(self, secret_key: bytes | None = None, key_dir: Path | None = None) -> None:
        if secret_key is not None:
            self._secret = secret_key
        else:
            env_secret = (
                os.environ.get("RAKSHA_CSRF_SECRET")
                or os.environ.get("VERCEL_PROJECT_ID")
                or os.environ.get("VERCEL_GIT_COMMIT_SHA")
                or ""
            ).strip()
            if env_secret:
                self._secret = hashlib.sha256(f"raksha-csrf:{env_secret}".encode("utf-8")).digest()
            elif os.environ.get("VERCEL"):
                self._secret = hashlib.sha256(b"raksha-carelink-vercel-default-hmac-key").digest()
            elif key_dir is not None:
                self._secret = _load_or_create_persistent_key(Path(key_dir), "csrf_hmac.key")
            else:
                self._secret = secrets.token_bytes(32)

    def issue_token(self, session_seed: str | None = None) -> tuple[str, str]:
        """Return (session_seed, signed_csrf_token)."""
        seed = session_seed or secrets.token_urlsafe(18)
        sig = hmac.new(self._secret, seed.encode("utf-8"), hashlib.sha256).hexdigest()
        return seed, f"{seed}.{sig}"

    def verify_token(self, cookie_seed: str, header_token: str) -> bool:
        """Verify header CSRF token matches HttpOnly cookie seed via constant-time HMAC compare."""
        if not cookie_seed or not header_token or "." not in header_token:
            return False
        token_seed, token_sig = header_token.split(".", 1)
        if not hmac.compare_digest(cookie_seed, token_seed):
            return False
        expected_sig = hmac.new(self._secret, token_seed.encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected_sig, token_sig)


def compute_audit_hash(
    prev_hash: str,
    timestamp: str,
    actor: str,
    action: str,
    target: str,
    client_ip: str,
    outcome: str,
) -> str:
    """Compute SHA-256 tamper-evident link hash for immutable audit trails."""
    raw = f"{prev_hash}|{timestamp}|{actor}|{action}|{target}|{client_ip}|{outcome}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def validate_pin_format(pin: str) -> tuple[bool, str]:
    """Validate that a Family Safe-PIN or Duress PIN is 4 to 8 digits."""
    clean = str(pin or "").strip()
    if not re.fullmatch(r"\d{4,8}", clean):
        return False, "PIN must be 4 to 8 digits (0-9)."
    return True, clean


def hash_pin(pin: str, salt_hex: str | None = None) -> tuple[str, str]:
    """Derive PBKDF2-HMAC-SHA256 hash for a 4-8 digit PIN with per-workspace random salt."""
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", pin.strip().encode("utf-8"), salt, 100_000).hex()
    return salt.hex(), digest


def verify_pin(pin: str, salt_hex: str, expected_hash_hex: str) -> bool:
    """Constant-time verification of a PIN against stored PBKDF2-HMAC-SHA256 hash."""
    if not pin or not salt_hex or not expected_hash_hex:
        return False
    try:
        _, candidate = hash_pin(pin, salt_hex)
    except ValueError:
        return False
    return hmac.compare_digest(candidate, expected_hash_hex)


def compute_evidence_seal(
    case_id: str,
    created_at: str,
    input_type: str,
    extracted_url: str,
    risk_score: int,
    content: str,
) -> str:
    """Compute deterministic SHA-256 evidence seal for 1930 / Chakshu cybercrime filings."""
    raw = f"{case_id}|{created_at}|{input_type}|{extracted_url}|{risk_score}|{content}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compute_sos_verification(sos_ref: str, created_at: str, sms_payload: str) -> str:
    """Compute tamper-evident SHA-256 checksum for an emergency SOS dispatch."""
    raw = f"{sos_ref}|{created_at}|{sms_payload}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Enforce strong password policy (>= 8 chars, letters + numbers/symbols, not common weak password)."""
    pw = str(password or "")
    if len(pw) < 8 or len(pw) > 128:
        return False, "Password must be 8 to 128 characters long."
    if pw.lower() in {"password", "password123", "12345678", "123456789", "qwerty123", "admin123", "raksha123"}:
        return False, "Choose a stronger, non-common password."
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"[\d\W_]", pw):
        return False, "Password must include at least one letter and one number or symbol."
    return True, pw


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    """Hash account password with PBKDF2-HMAC-SHA256 (200,000 iterations) and random salt."""
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000).hex()
    return salt.hex(), digest


def verify_password(password: str, salt_hex: str, expected_hash_hex: str) -> bool:
    """Constant-time PBKDF2-HMAC-SHA256 password verification."""
    if not password or not salt_hex or not expected_hash_hex:
        return False
    try:
        _, candidate = hash_password(password, salt_hex)
    except ValueError:
        return False
    return hmac.compare_digest(candidate, expected_hash_hex)


def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 TOTP secret compatible with Microsoft Authenticator."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_otpauth_uri(username: str, secret: str, issuer: str = "RakshaCareLink") -> str:
    """Build standard RFC 6238 otpauth URI scannable by Microsoft Authenticator."""
    safe_issuer = urllib.parse.quote(issuer)
    safe_user = urllib.parse.quote(username)
    return f"otpauth://totp/{safe_issuer}:{safe_user}?secret={secret}&issuer={safe_issuer}&algorithm=SHA1&digits=6&period=30"


def compute_totp(secret: str, for_time: int | None = None, step_seconds: int = 30, digits: int = 6) -> str:
    """Compute a 6-digit RFC 6238 TOTP code using HMAC-SHA1."""
    clean = re.sub(r"[\s\-]", "", str(secret or "").upper())
    padded = clean + "=" * (-len(clean) % 8)
    key = base64.b32decode(padded, casefold=True)
    ts = int(time.time() if for_time is None else for_time)
    counter = ts // step_seconds
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def verify_totp_code(
    secret: str,
    code: str,
    last_used_step: int | None = None,
    for_time: int | None = None,
    step_seconds: int = 30,
    window: int = 1,
) -> tuple[bool, int]:
    """Verify a 6-digit Microsoft Authenticator TOTP code with clock-skew tolerance and anti-replay."""
    clean_code = re.sub(r"\s+", "", str(code or ""))
    if not re.fullmatch(r"\d{6}", clean_code) or not secret:
        return False, -1
    ts = int(time.time() if for_time is None else for_time)
    base_step = ts // step_seconds
    for offset in range(-window, window + 1):
        step = base_step + offset
        if step < 0:
            continue
        if last_used_step is not None and step <= int(last_used_step):
            continue
        candidate = compute_totp(secret, for_time=step * step_seconds, step_seconds=step_seconds)
        if hmac.compare_digest(candidate, clean_code):
            return True, step
    return False, -1


class VaultCipher:
    """Authenticated at-rest cipher (SHA-256 CTR + HMAC-SHA256 Encrypt-then-MAC) for secrets & confidential documents."""

    def __init__(self, master_secret: bytes | None = None, key_dir: Path | None = None) -> None:
        if master_secret is not None:
            self._master = master_secret
        else:
            env_secret = (
                os.environ.get("RAKSHA_VAULT_SECRET")
                or os.environ.get("RAKSHA_SESSION_SECRET")
                or os.environ.get("RAKSHA_CSRF_SECRET")
                or os.environ.get("VERCEL_PROJECT_ID")
                or os.environ.get("VERCEL_GIT_COMMIT_SHA")
                or ""
            ).strip()
            if env_secret:
                self._master = hashlib.sha256(f"raksha-vault-master-v1:{env_secret}".encode("utf-8")).digest()
            elif os.environ.get("VERCEL"):
                self._master = hashlib.sha256(b"raksha-carelink-vercel-vault-master").digest()
            elif key_dir is not None:
                self._master = _load_or_create_persistent_key(Path(key_dir), "vault_master.key")
            else:
                self._master = secrets.token_bytes(32)

    def _derive_keys(self, context: str, salt: bytes) -> tuple[bytes, bytes]:
        enc_key = hashlib.pbkdf2_hmac("sha256", self._master + context.encode("utf-8"), b"enc|" + salt, 2000, dklen=32)
        mac_key = hashlib.pbkdf2_hmac("sha256", self._master + context.encode("utf-8"), b"mac|" + salt, 2000, dklen=32)
        return enc_key, mac_key

    def _keystream(self, enc_key: bytes, nonce: bytes, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            block = hashlib.sha256(enc_key + nonce + struct.pack(">I", counter)).digest()
            out.extend(block)
            counter += 1
        return bytes(out[:length])

    def encrypt_text(self, plaintext: str, context: str = "default") -> str:
        raw = plaintext.encode("utf-8")
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(16)
        enc_key, mac_key = self._derive_keys(context, salt)
        stream = self._keystream(enc_key, nonce, len(raw))
        ct = bytes(a ^ b for a, b in zip(raw, stream))
        tag = hmac.new(mac_key, b"v1|" + context.encode("utf-8") + salt + nonce + ct, hashlib.sha256).hexdigest()
        return f"v1:{base64.b64encode(salt).decode('ascii')}:{base64.b64encode(nonce).decode('ascii')}:{base64.b64encode(ct).decode('ascii')}:{tag}"

    def decrypt_text(self, token: str, context: str = "default") -> str | None:
        if not token or not token.startswith("v1:"):
            return None
        try:
            _, s_b64, n_b64, c_b64, tag = token.split(":", 4)
            salt = base64.b64decode(s_b64)
            nonce = base64.b64decode(n_b64)
            ct = base64.b64decode(c_b64)
            enc_key, mac_key = self._derive_keys(context, salt)
            expected = hmac.new(mac_key, b"v1|" + context.encode("utf-8") + salt + nonce + ct, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, tag):
                return None
            stream = self._keystream(enc_key, nonce, len(ct))
            pt = bytes(a ^ b for a, b in zip(ct, stream))
            return pt.decode("utf-8")
        except Exception:
            return None


class SessionTokenManager:
    """Stateless HMAC-SHA256 signed session, 2FA pre-auth, Vault-unlock, and remembered-device tokens."""

    def __init__(self, secret_key: bytes | None = None, key_dir: Path | None = None) -> None:
        if secret_key is not None:
            self._secret = secret_key
        else:
            env_secret = (
                os.environ.get("RAKSHA_SESSION_SECRET")
                or os.environ.get("RAKSHA_CSRF_SECRET")
                or os.environ.get("VERCEL_PROJECT_ID")
                or os.environ.get("VERCEL_GIT_COMMIT_SHA")
                or ""
            ).strip()
            if env_secret:
                self._secret = hashlib.sha256(f"raksha-session-v1:{env_secret}".encode("utf-8")).digest()
            elif os.environ.get("VERCEL"):
                self._secret = hashlib.sha256(b"raksha-carelink-vercel-session-hmac-key").digest()
            elif key_dir is not None:
                self._secret = _load_or_create_persistent_key(Path(key_dir), "session_hmac.key")
            else:
                self._secret = secrets.token_bytes(32)

    def issue_remembered_profiles(self, profiles: list[dict[str, Any]], ttl_seconds: int = 30 * 86400) -> str:
        """Sign non-sensitive quick-login profile metadata (username, display name, color, 2FA flag) for trusted-device cookie."""
        compact: list[dict[str, Any]] = []
        seen: set[str] = set()
        for item in profiles:
            usr = str(item.get("username") or item.get("usr") or "").strip().lower()
            if not usr or usr in seen:
                continue
            seen.add(usr)
            compact.append(
                {
                    "usr": usr,
                    "dn": str(item.get("display_name") or item.get("dn") or usr)[:60],
                    "col": str(item.get("avatar_color") or item.get("col") or "#163b84")[:16],
                    "cat": str(item.get("account_category") or item.get("cat") or "personal")[:20],
                    "t2": bool(item.get("totp_enabled") if "totp_enabled" in item else item.get("t2")),
                    "lu": str(item.get("last_login_at") or item.get("lu") or "")[:32],
                }
            )
            if len(compact) >= 8:
                break
        payload = {"typ": "remember", "exp": int(time.time()) + ttl_seconds, "items": compact}
        b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")
        sig = hmac.new(self._secret, b64.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{b64}.{sig}"

    def verify_remembered_profiles(self, token: str) -> list[dict[str, Any]]:
        """Decode and authenticate trusted-device remembered profile list."""
        if not token or "." not in token:
            return []
        b64, sig = token.split(".", 1)
        expected = hmac.new(self._secret, b64.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return []
        try:
            padded = b64 + "=" * (-len(b64) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            if not isinstance(data, dict) or str(data.get("typ")) != "remember":
                return []
            if int(data.get("exp", 0)) < int(time.time()):
                return []
            items = data.get("items")
            if not isinstance(items, list):
                return []
            return [
                {
                    "username": str(i.get("usr", "")).strip().lower(),
                    "display_name": str(i.get("dn", "")),
                    "avatar_color": str(i.get("col", "#163b84")),
                    "account_category": str(i.get("cat", "personal")),
                    "totp_enabled": bool(i.get("t2")),
                    "last_login_at": str(i.get("lu", "")),
                }
                for i in items
                if isinstance(i, dict) and str(i.get("usr", "")).strip()
            ]
        except Exception:
            return []

    def seal_trusted_password_claim(
        self,
        user_id: int,
        username: str,
        token_version: int,
        pw_fp: str,
        cipher: VaultCipher,
        ttl_seconds: int = 30 * 86400,
    ) -> str:
        """Create an encrypted trusted-device password verifier bound to live token_version and pw_hash digest."""
        payload = {
            "u": int(user_id),
            "n": str(username).strip().lower(),
            "v": int(token_version),
            "p": str(pw_fp)[:32],
            "e": int(time.time()) + ttl_seconds,
        }
        return cipher.encrypt_text(json.dumps(payload, separators=(",", ":")), context="trusted_pw_claim")

    def check_trusted_password_claim(
        self,
        claim_token: str,
        expected_user_id: int,
        expected_username: str,
        expected_token_version: int,
        expected_pw_fp: str,
        cipher: VaultCipher,
    ) -> bool:
        """Verify an encrypted trusted-device password claim matches live password hash and token_version."""
        raw = cipher.decrypt_text(claim_token, context="trusted_pw_claim")
        if not raw:
            return False
        try:
            data = json.loads(raw)
            if not isinstance(data, dict):
                return False
            if int(data.get("e", 0)) < int(time.time()):
                return False
            if int(data.get("u", -1)) != int(expected_user_id):
                return False
            if str(data.get("n", "")) != str(expected_username).strip().lower():
                return False
            if int(data.get("v", -1)) != int(expected_token_version):
                return False
            return hmac.compare_digest(str(data.get("p", "")), str(expected_pw_fp)[:32])
        except Exception:
            return False

    def issue_trusted_password_map(self, creds_map: dict[str, str], ttl_seconds: int = 30 * 86400) -> str:
        """Sign a trusted-device map of {username: encrypted_claim} stored strictly in an HttpOnly cookie."""
        trimmed: dict[str, str] = {}
        for k, v in list(creds_map.items())[:6]:
            clean_k = str(k or "").strip().lower()
            if clean_k and isinstance(v, str) and v.startswith("v1:"):
                trimmed[clean_k] = v
        payload = {"typ": "pw_creds", "exp": int(time.time()) + ttl_seconds, "m": trimmed}
        b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")
        sig = hmac.new(self._secret, b64.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{b64}.{sig}"

    def verify_trusted_password_map(self, token: str) -> dict[str, str]:
        """Verify and return trusted-device {username: encrypted_claim} map."""
        if not token or "." not in token:
            return {}
        b64, sig = token.split(".", 1)
        expected = hmac.new(self._secret, b64.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return {}
        try:
            padded = b64 + "=" * (-len(b64) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            if not isinstance(data, dict) or str(data.get("typ")) != "pw_creds":
                return {}
            if int(data.get("exp", 0)) < int(time.time()):
                return {}
            raw_map = data.get("m")
            if not isinstance(raw_map, dict):
                return {}
            return {
                str(k).strip().lower(): str(v)
                for k, v in raw_map.items()
                if str(k).strip() and isinstance(v, str) and v.startswith("v1:")
            }
        except Exception:
            return {}

    def issue_session(
        self,
        user_id: int,
        username: str,
        space_id: str,
        token_version: int = 1,
        ttl_seconds: int = 86400,
        purpose: str = "session",
    ) -> str:
        payload = {
            "uid": int(user_id),
            "usr": str(username),
            "spc": str(space_id),
            "ver": int(token_version),
            "typ": str(purpose),
            "exp": int(time.time()) + ttl_seconds,
            "jti": secrets.token_hex(8),
        }
        b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")
        sig = hmac.new(self._secret, b64.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{b64}.{sig}"

    def verify_session(self, token: str, expected_purpose: str = "session") -> dict[str, Any] | None:
        if not token or "." not in token:
            return None
        b64, sig = token.split(".", 1)
        expected = hmac.new(self._secret, b64.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return None
        try:
            padded = b64 + "=" * (-len(b64) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            if not isinstance(data, dict) or int(data.get("exp", 0)) < int(time.time()):
                return None
            if str(data.get("typ") or "session") != expected_purpose:
                return None
            return data
        except Exception:
            return None


def build_security_headers() -> dict[str, str]:
    """Return strict OWASP-hardened HTTP response headers."""
    return {
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "X-XSS-Protection": "0",
        "X-Permitted-Cross-Domain-Policies": "none",
        "X-DNS-Prefetch-Control": "off",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Permissions-Policy": "camera=(), microphone=(self), geolocation=(self), payment=()",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
        "Content-Security-Policy": (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "media-src 'self' blob:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self';"
        ),
    }
