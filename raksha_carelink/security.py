"""Enterprise OWASP Web Application Firewall (WAF), CSRF, Rate Limiter, Security Headers & Audit Chain."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Any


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
]

ALLOWED_IMAGE_PREFIXES = (
    "data:image/png;base64,",
    "data:image/jpeg;base64,",
    "data:image/jpg;base64,",
    "data:image/webp;base64,",
)


def inspect_data_url_malware(location: str, value: str) -> tuple[bool, str, str]:
    """Verify uploaded base64 image payloads against strict MIME, size, and binary magic-byte virus checks."""
    low = value.lower()
    if low.startswith("data:"):
        if not any(low.startswith(pref) for pref in ALLOWED_IMAGE_PREFIXES):
            return True, "MALWARE_UPLOAD_GUARD", f"Blocked disallowed or executable data URI type in {location}"
        if len(value) > 2_000_000:
            return True, "MALWARE_UPLOAD_GUARD", f"Blocked oversized image payload (>2MB) in {location}"
        b64_part = value.split(",", 1)[1] if "," in value else ""
        try:
            head_bytes = base64.b64decode(b64_part[:160] + "===", validate=False)
        except Exception:
            return True, "MALWARE_UPLOAD_GUARD", f"Blocked corrupted base64 upload in {location}"
        # Reject executable / archive / script polyglots disguised with an image prefix
        if head_bytes.startswith((b"MZ", b"\x7fELF", b"PK\x03\x04", b"%PDF", b"<?php", b"<script", b"<svg", b"<!DOCTYPE")):
            return True, "MALWARE_UPLOAD_GUARD", f"Detected executable or script polyglot signature inside upload ({location})"
        if low.startswith("data:image/png;base64,") and not head_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            return True, "MALWARE_UPLOAD_GUARD", f"Invalid PNG magic header inside upload ({location})"
        if (low.startswith("data:image/jpeg;base64,") or low.startswith("data:image/jpg;base64,")) and not head_bytes.startswith(b"\xff\xd8\xff"):
            return True, "MALWARE_UPLOAD_GUARD", f"Invalid JPEG magic header inside upload ({location})"
        if low.startswith("data:image/webp;base64,") and not (head_bytes.startswith(b"RIFF") and b"WEBP" in head_bytes[:16]):
            return True, "MALWARE_UPLOAD_GUARD", f"Invalid WebP magic header inside upload ({location})"
    return False, "", ""


class WAFEngine:
    """In-process Web Application Firewall inspecting headers, paths, queries, uploads, and JSON inputs."""

    def inspect_value(self, location: str, value: str) -> tuple[bool, str, str]:
        """Return (blocked, rule_id, reason) if value triggers a WAF or anti-malware signature."""
        if not value:
            return False, "", ""
        if "\x00" in value:
            return True, "HEADER_INJECTION_CRLF", f"Detected null-byte injection in {location}"
        if value.lower().startswith("data:"):
            return inspect_data_url_malware(location, value)
        for rule_id, reason, pattern in WAF_SIGNATURES:
            if pattern.search(value):
                return True, rule_id, f"{reason} in {location}"
        return False, "", ""

    def inspect_headers(self, headers: Any) -> tuple[bool, str, str]:
        """Inspect security-sensitive HTTP headers for CRLF smuggling and injection."""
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

    def inspect_request(self, path: str, query_str: str, body: Any, headers: Any = None) -> tuple[bool, str, str]:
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
                    blocked, rule_id, reason = self.inspect_value(loc, item)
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

    def __init__(self, secret_key: bytes | None = None) -> None:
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


class SessionTokenManager:
    """Stateless HMAC-SHA256 signed session tokens for isolated private user profiles (serverless-safe)."""

    def __init__(self, secret_key: bytes | None = None) -> None:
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
            else:
                self._secret = secrets.token_bytes(32)

    def issue_session(self, user_id: int, username: str, space_id: str, token_version: int = 1, ttl_seconds: int = 86400) -> str:
        payload = {
            "uid": int(user_id),
            "usr": str(username),
            "spc": str(space_id),
            "ver": int(token_version),
            "exp": int(time.time()) + ttl_seconds,
            "jti": secrets.token_hex(8),
        }
        b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")
        sig = hmac.new(self._secret, b64.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{b64}.{sig}"

    def verify_session(self, token: str) -> dict[str, Any] | None:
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
