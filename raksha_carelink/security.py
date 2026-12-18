"""Enterprise OWASP Web Application Firewall (WAF), CSRF, Rate Limiter, Security Headers & Audit Chain."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Any


# Signature rules blocking SQL Injection, XSS, Path Traversal, SSRF & Command Injection
WAF_SIGNATURES: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "SQL_INJECTION",
        "Detected SQL injection operator or tautology payload",
        re.compile(
            r"(?:\bunion\b\s+\bselect\b|\bselect\b.+\bfrom\b|\bdrop\b\s+\btable\b|"
            r"\binsert\b\s+\binto\b|\bdelete\b\s+\bfrom\b|'\s*or\s*'?\d+'?\s*=\s*'?\d+|"
            r"--\s*$|;\s*--|\bsleep\s*\(|\bbenchmark\s*\()",
            re.I,
        ),
    ),
    (
        "XSS_INJECTION",
        "Detected Cross-Site Scripting (XSS) tag or event handler payload",
        re.compile(
            r"(?:<\s*script\b|</\s*script\s*>|javascript\s*:|\bon(?:error|load|click|mouseover|focus)\s*=|"
            r"<\s*iframe\b|<\s*svg\b[^>]*\bon\w+\s*=|document\.cookie|window\.location)",
            re.I,
        ),
    ),
    (
        "PATH_TRAVERSAL",
        "Detected directory traversal or sensitive OS file probe",
        re.compile(r"(?:\.\./|\.\.\\|%2e%2e|/etc/passwd|/etc/shadow|win\.ini|boot\.ini)", re.I),
    ),
    (
        "CMD_INJECTION",
        "Detected shell command injection sequence",
        re.compile(r"(?:;\s*(?:rm|cat|curl|wget|powershell|cmd|bash|sh)\b|\|\|\s*\w+|`[^`]+`|\$\([^)]+\))", re.I),
    ),
]


class WAFEngine:
    """In-process Web Application Firewall inspecting paths, queries, and JSON inputs."""

    def inspect_value(self, location: str, value: str) -> tuple[bool, str, str]:
        """Return (blocked, rule_id, reason) if value triggers a WAF signature."""
        if not value:
            return False, "", ""
        for rule_id, reason, pattern in WAF_SIGNATURES:
            if pattern.search(value):
                return True, rule_id, f"{reason} in {location}"
        return False, "", ""

    def inspect_request(self, path: str, query_str: str, body: Any) -> tuple[bool, str, str]:
        """Inspect request path, query parameters, and JSON payload recursively."""
        for loc, val in (("path", path), ("query", query_str)):
            blocked, rule_id, reason = self.inspect_value(loc, val)
            if blocked:
                return blocked, rule_id, reason

        if isinstance(body, dict):
            stack: list[tuple[str, Any]] = [(f"body.{k}", v) for k, v in body.items()]
            while stack:
                loc, item = stack.pop()
                if isinstance(item, str):
                    # Skip base64 image data URLs cleanly while still checking short prefixes
                    sample = item[:256] if item.startswith("data:image/") else item
                    blocked, rule_id, reason = self.inspect_value(loc, sample)
                    if blocked:
                        return blocked, rule_id, reason
                elif isinstance(item, dict):
                    for k, v in item.items():
                        stack.append((f"{loc}.{k}", v))
                elif isinstance(item, list):
                    for idx, v in enumerate(item):
                        stack.append((f"{loc}[{idx}]", v))
        return False, "", ""


class SlidingWindowRateLimiter:
    """Thread-safe per-IP sliding-window rate limiter mitigating brute-force and volumetric abuse."""

    def __init__(self, general_limit: int = 180, sensitive_limit: int = 40, window_seconds: int = 60) -> None:
        self.general_limit = general_limit
        self.sensitive_limit = sensitive_limit
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._general_hits: dict[str, deque[float]] = defaultdict(deque)
        self._sensitive_hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, client_ip: str, is_sensitive: bool = False) -> tuple[bool, int, int]:
        """Return (allowed, remaining, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        limit = self.sensitive_limit if is_sensitive else self.general_limit
        bucket_map = self._sensitive_hits if is_sensitive else self._general_hits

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


def build_security_headers() -> dict[str, str]:
    """Return strict OWASP-hardened HTTP response headers."""
    return {
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "X-XSS-Protection": "0",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Permissions-Policy": "camera=(), microphone=(self), geolocation=(self), payment=()",
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
        "Content-Security-Policy": (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self';"
        ),
    }
