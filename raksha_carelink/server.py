"""OWASP-hardened HTTP REST API with WAF, CSRF, Rate Limiting, Caller/APK Guard, Maternal Routing, ACK/NACK & Vitals."""

from __future__ import annotations

import hmac
import json
import mimetypes
import os
import re
import secrets
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .assistant import get_assistant_capabilities, handle_assistant_chat, synthesize_neural_speech
from .auth import AuthRegistry
from .db import Database, get_database_for_space, sanitize_space_id
from .engines import (
    build_fhir_r4_bundle,
    build_referral_payload,
    build_sos_sms_payload,
    classify_scam_input,
    compute_adherence_traffic_light,
    compute_referral_metrics,
    decode_sms_token,
    evaluate_recovery_vital,
    inspect_caller_or_apk,
    inspect_upi_payload,
    parse_discharge_summary,
    recommend_hospital,
)
from .knowledge_base import NATIONAL_HELPLINES, OFFLINE_FIRST_AID, SENIOR_SCAM_QUIZ
from .qr_gen import generate_qr_svg
from .security import (
    CSRFManager,
    SessionTokenManager,
    SlidingWindowRateLimiter,
    VaultCipher,
    WAFEngine,
    WAF_SIGNATURES,
    build_security_headers,
)

PUBLIC_DIR = Path(__file__).resolve().parent.parent / "public"

mimetypes.add_type("application/manifest+json", ".webmanifest")
mimetypes.add_type("application/javascript", ".js")


_SERVERLESS_STATE: dict[str, Any] = {}


def _get_serverless_state() -> dict[str, Any]:
    if not _SERVERLESS_STATE:
        db = Database()
        perm_dir = Path(db.db_path).parent / "permanent_profiles"
        key_dir = perm_dir / ".keys"
        _SERVERLESS_STATE["db"] = db
        _SERVERLESS_STATE["auth"] = AuthRegistry(Path(db.db_path).parent / "raksha_auth_accounts.db", profiles_dir=perm_dir)
        _SERVERLESS_STATE["public_dir"] = PUBLIC_DIR
        _SERVERLESS_STATE["waf"] = WAFEngine()
        _SERVERLESS_STATE["limiter"] = SlidingWindowRateLimiter()
        _SERVERLESS_STATE["csrf"] = CSRFManager(key_dir=key_dir)
        _SERVERLESS_STATE["sessions"] = SessionTokenManager(key_dir=key_dir)
        _SERVERLESS_STATE["vault_cipher"] = VaultCipher(key_dir=key_dir)
    return _SERVERLESS_STATE


class RakshaCareLinkHandler(BaseHTTPRequestHandler):
    """Hardened REST API + accessible web server with active WAF, isolated user auth, and audit logging."""

    server_version = "RakshaCareLink/3.0"

    @property
    def db(self) -> Database:
        val = getattr(self.server, "db", None)
        return val if val is not None else _get_serverless_state()["db"]

    @property
    def auth(self) -> AuthRegistry:
        val = getattr(self.server, "auth", None)
        return val if val is not None else _get_serverless_state()["auth"]

    @property
    def public_dir(self) -> Path:
        val = getattr(self.server, "public_dir", None)
        return val if val is not None else _get_serverless_state()["public_dir"]

    @property
    def waf(self) -> WAFEngine:
        val = getattr(self.server, "waf", None)
        return val if val is not None else _get_serverless_state()["waf"]

    @property
    def limiter(self) -> SlidingWindowRateLimiter:
        val = getattr(self.server, "limiter", None)
        return val if val is not None else _get_serverless_state()["limiter"]

    @property
    def csrf(self) -> CSRFManager:
        val = getattr(self.server, "csrf", None)
        return val if val is not None else _get_serverless_state()["csrf"]

    @property
    def sessions(self) -> SessionTokenManager:
        val = getattr(self.server, "sessions", None)
        return val if val is not None else _get_serverless_state()["sessions"]

    @property
    def vault_cipher(self) -> VaultCipher:
        val = getattr(self.server, "vault_cipher", None)
        return val if val is not None else _get_serverless_state()["vault_cipher"]

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _client_ip(self) -> str:
        fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        if fwd:
            return fwd
        return str(self.client_address[0] if self.client_address else "127.0.0.1")

    def _resolve_request_target(self) -> tuple[str, str, dict[str, list[str]]]:
        """Resolve original API path & query across direct HTTP and Vercel rewrites."""
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query, keep_blank_values=False)
        path = parsed.path

        if path in ("/api/index.py", "/api/index", "/api", "/"):
            rewritten = query.pop("__path", [None])[0]
            if rewritten:
                rewritten = rewritten.strip()
                if not rewritten.startswith("/"):
                    rewritten = f"/api/{rewritten}"
                path = rewritten
            else:
                orig = (
                    self.headers.get("X-Vercel-Original-Path")
                    or self.headers.get("X-Original-URL")
                    or ""
                ).strip()
                if orig:
                    path = urlparse(orig).path or path
                else:
                    matches = self.headers.get("X-Now-Route-Matches", "").strip()
                    if matches:
                        match_qs = parse_qs(matches)
                        seg = (match_qs.get("1") or match_qs.get("path") or [None])[0]
                        if seg:
                            seg = seg.lstrip("/")
                            path = seg if seg.startswith("api/") else f"/api/{seg}"
                            if not path.startswith("/"):
                                path = f"/{path}"
        else:
            query.pop("__path", None)

        if "__path=" in parsed.query:
            raw_parts = [p for p in parsed.query.split("&") if not p.startswith("__path=")]
            clean_query_str = "&".join(raw_parts)
        else:
            clean_query_str = parsed.query
        return path, clean_query_str, query

    def _is_https(self) -> bool:
        return bool(os.environ.get("VERCEL") or self.headers.get("X-Forwarded-Proto") == "https")

    def _cookie_suffix(self) -> str:
        return "Path=/; HttpOnly; SameSite=Strict" + ("; Secure" if self._is_https() else "")

    def _parse_cookies(self) -> SimpleCookie:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            cookie = SimpleCookie()
        return cookie

    def _current_session(self) -> dict[str, Any] | None:
        morsel = self._parse_cookies().get("rc_auth_session")
        if not morsel or not morsel.value:
            return None
        sess = self.sessions.verify_session(morsel.value, expected_purpose="session")
        if not sess:
            return None
        acct = self.auth.get_account_by_id(int(sess["uid"]))
        if acct is None or int(acct["token_version"]) != int(sess.get("ver", 1)):
            return None
        return sess

    def _current_vault_unlock(self, sess: dict[str, Any] | None = None) -> dict[str, Any] | None:
        active_sess = sess or self._current_session()
        if not active_sess:
            return None
        acct = self.auth.get_account_by_id(int(active_sess["uid"]))
        if not acct or not acct.get("totp_enabled"):
            return None
        morsel = self._parse_cookies().get("rc_vault_unlock")
        if not morsel or not morsel.value:
            return None
        vs = self.sessions.verify_session(morsel.value, expected_purpose="vault_unlock")
        if not vs:
            return None
        if (
            int(vs.get("uid", -1)) != int(active_sess["uid"])
            or str(vs.get("spc", "")) != str(active_sess["spc"])
            or int(vs.get("ver", -1)) != int(acct["token_version"])
        ):
            return None
        return vs

    def _require_unlocked_vault(self) -> tuple[dict[str, Any], dict[str, Any], Database] | None:
        ip = self._client_ip()
        sess = self._current_session()
        if not sess:
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Sign in to your private profile first.", "requires_auth": True},
            )
            return None
        acct = self.auth.get_account_by_id(int(sess["uid"]))
        if not acct:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Account unavailable.", "requires_auth": True})
            return None
        if not acct.get("totp_enabled"):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "error": "Enable Microsoft Authenticator Two-Factor Authentication (2FA) before accessing Confidential Documents.",
                    "requires_2fa_setup": True,
                },
            )
            return None
        if not self._current_vault_unlock(sess):
            self.db.log_audit("VAULT_2FA_GUARD", "DENY_LOCKED_VAULT_ACCESS", str(acct["username"]), ip, "403_LOCKED")
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "error": "Confidential Vault is locked. Verify BOTH your password and Microsoft Authenticator 6-digit code to unlock.",
                    "requires_vault_unlock": True,
                },
            )
            return None
        user_db = get_database_for_space(str(sess["spc"]), self.db)
        return sess, acct, user_db

    def _active_db_or_forbid(
        self,
        body: dict[str, Any] | None = None,
        query: dict[str, list[str]] | None = None,
    ) -> Database | None:
        q = query if query is not None else self._resolve_request_target()[2]
        raw_space = q.get("space", [None])[0] or self.headers.get("X-Workspace-ID")
        if not raw_space and body:
            raw_space = body.get("space_id")

        session = self._current_session()
        if not raw_space or str(raw_space).strip().upper() == "MY":
            target_space = session["spc"] if session else "DEMO-INDIA"
        else:
            target_space = sanitize_space_id(str(raw_space))

        if self.auth.is_protected_space(target_space):
            if not session or not hmac.compare_digest(str(session.get("spc", "")), target_space):
                ip = self._client_ip()
                self.limiter.record_threat_strike(ip)
                self.db.log_audit("IDOR_GUARD", "BLOCK_CROSS_PROFILE_ACCESS", target_space, ip, "403_FORBIDDEN")
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Access denied: This personal profile is private and locked to its authenticated owner."},
                )
                return None

        return get_database_for_space(target_space, self.db)

    def _active_db(self, body: dict[str, Any] | None = None, query: dict[str, list[str]] | None = None) -> Database:
        db = self._active_db_or_forbid(body=body, query=query)
        return db if db is not None else self.db

    def _trusted_creds_map(self) -> dict[str, str]:
        morsel = self._parse_cookies().get("rc_remembered_creds")
        if not morsel or not morsel.value:
            return {}
        return self.sessions.verify_trusted_password_map(morsel.value)

    def _verify_trusted_password_claim(self, username: str) -> bool:
        clean = str(username or "").strip().lower()
        creds = self._trusted_creds_map()
        claim = creds.get(clean)
        if not claim:
            return False
        fp = self.auth.get_account_pw_fingerprint(clean)
        if fp is None:
            return False
        return self.sessions.check_trusted_password_claim(
            claim,
            fp["id"],
            fp["username"],
            fp["token_version"],
            fp["pw_fp"],
            self.vault_cipher,
        )

    def _remembered_creds_cookie_header(
        self,
        username: str | None = None,
        remember_password: bool = False,
        forget_username: str | None = None,
        clear_all: bool = False,
    ) -> str | None:
        if clear_all:
            return f"rc_remembered_creds=; {self._cookie_suffix()}; Max-Age=0"
        current = self._trusted_creds_map()
        if forget_username:
            target = forget_username.strip().lower()
            current.pop(target, None)
            if not current:
                return f"rc_remembered_creds=; {self._cookie_suffix()}; Max-Age=0"
            tok = self.sessions.issue_trusted_password_map(current)
            return f"rc_remembered_creds={tok}; {self._cookie_suffix()}; Max-Age=2592000"
        if username:
            clean = username.strip().lower()
            if remember_password:
                fp = self.auth.get_account_pw_fingerprint(clean)
                if fp is None:
                    return None
                claim = self.sessions.seal_trusted_password_claim(
                    fp["id"],
                    fp["username"],
                    fp["token_version"],
                    fp["pw_fp"],
                    self.vault_cipher,
                )
                current.pop(clean, None)
                updated = {clean: claim, **current}
                tok = self.sessions.issue_trusted_password_map(updated)
                return f"rc_remembered_creds={tok}; {self._cookie_suffix()}; Max-Age=2592000"
            if clean in current:
                current.pop(clean, None)
                if not current:
                    return f"rc_remembered_creds=; {self._cookie_suffix()}; Max-Age=0"
                tok = self.sessions.issue_trusted_password_map(current)
                return f"rc_remembered_creds={tok}; {self._cookie_suffix()}; Max-Age=2592000"
        return None

    def _remembered_profiles(self) -> list[dict[str, Any]]:
        morsel = self._parse_cookies().get("rc_remembered_users")
        if not morsel or not morsel.value:
            return []
        entries = self.sessions.verify_remembered_profiles(morsel.value)
        validated: list[dict[str, Any]] = []
        for entry in entries:
            acct = self.auth.get_account_by_username(entry["username"])
            if acct is None:
                continue
            validated.append(
                {
                    "username": acct["username"],
                    "display_name": acct["display_name"],
                    "account_category": acct["account_category"],
                    "avatar_color": acct["avatar_color"],
                    "totp_enabled": acct["totp_enabled"],
                    "has_remembered_password": self._verify_trusted_password_claim(acct["username"]),
                    "storage_folder": acct["storage_folder"],
                    "last_login_at": acct["last_login_at"],
                }
            )
        return validated

    def _remembered_cookie_header(
        self,
        user: dict[str, Any] | None = None,
        remember: bool = True,
        forget_username: str | None = None,
        clear_all: bool = False,
        only_if_present: bool = False,
    ) -> str | None:
        if clear_all:
            return f"rc_remembered_users=; {self._cookie_suffix()}; Max-Age=0"
        current = self._remembered_profiles()
        if only_if_present and user is not None:
            uname = str(user.get("username", "")).strip().lower()
            if not any(p["username"] == uname for p in current):
                return None
        if forget_username:
            target = forget_username.strip().lower()
            updated = [p for p in current if p["username"] != target]
            if not updated:
                return f"rc_remembered_users=; {self._cookie_suffix()}; Max-Age=0"
            tok = self.sessions.issue_remembered_profiles(updated)
            return f"rc_remembered_users={tok}; {self._cookie_suffix()}; Max-Age=2592000"
        if user is not None:
            uname = str(user.get("username", "")).strip().lower()
            others = [p for p in current if p["username"] != uname]
            if remember:
                updated = [user, *others][:8]
                tok = self.sessions.issue_remembered_profiles(updated)
                return f"rc_remembered_users={tok}; {self._cookie_suffix()}; Max-Age=2592000"
            if not others:
                return f"rc_remembered_users=; {self._cookie_suffix()}; Max-Age=0"
            tok = self.sessions.issue_remembered_profiles(others)
            return f"rc_remembered_users={tok}; {self._cookie_suffix()}; Max-Age=2592000"
        return None

    def _apply_common_headers(self, extra_headers: dict[str, Any] | list[tuple[str, str]] | None = None) -> None:
        for k, v in build_security_headers().items():
            self.send_header(k, v)
        if extra_headers:
            items = extra_headers.items() if isinstance(extra_headers, dict) else extra_headers
            for k, v in items:
                if isinstance(v, (list, tuple)):
                    for sub in v:
                        self.send_header(k, str(sub))
                else:
                    self.send_header(k, str(v))

    def _send_json(self, status: int, payload: Any, extra_headers: dict[str, Any] | list[tuple[str, str]] | None = None) -> None:
        raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self._apply_common_headers(extra_headers)
        self.end_headers()
        self.wfile.write(raw)

    def _send_svg(self, svg_text: str) -> None:
        raw = svg_text.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self._apply_common_headers()
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        if length > 5 * 1024 * 1024:
            raise ValueError("Payload exceeds 5MB limit")
        raw = self.rfile.read(length).decode("utf-8")
        data = json.loads(raw) if raw.strip() else {}
        if not isinstance(data, dict):
            raise ValueError("JSON payload must be an object")
        return data

    def _check_rate_and_waf(
        self,
        path: str,
        query_str: str,
        body: Any = None,
        is_sensitive: bool = False,
        is_auth: bool = False,
        allow_pdf: bool = False,
    ) -> bool:
        ip = self._client_ip()
        quarantined, q_retry = self.limiter.is_quarantined(ip)
        if quarantined:
            self.waf.record_outcome(True, "FIREWALL_IP_QUARANTINE")
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "error": "IP temporarily quarantined by RakshaCareLink Adaptive Firewall due to repeated attack probes.",
                    "rule": "FIREWALL_IP_QUARANTINE",
                    "retry_after_seconds": q_retry,
                },
                extra_headers={"X-WAF-Blocked": "FIREWALL_IP_QUARANTINE", "Retry-After": str(q_retry)},
            )
            return False

        allowed, remaining, retry_after = self.limiter.check(ip, is_sensitive=is_sensitive, is_auth=is_auth)
        if not allowed:
            self.waf.record_outcome(True, "RATE_LIMIT_BLOCK")
            self.db.log_audit("ANONYMOUS", "RATE_LIMIT_BLOCK", path, ip, "429_BLOCKED")
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": "Rate limit exceeded. Please slow down.", "retry_after_seconds": retry_after},
                extra_headers={"Retry-After": str(retry_after), "X-RateLimit-Remaining": "0"},
            )
            return False

        blocked, rule_id, reason = self.waf.inspect_request(path, query_str, body, headers=self.headers, allow_pdf=allow_pdf)
        self.waf.record_outcome(blocked, rule_id)
        if blocked:
            incident_id = f"WAF-{secrets.token_hex(4).upper()}"
            just_quarantined = self.limiter.record_threat_strike(ip)
            self.db.log_audit(
                "WAF_SHIELD",
                "WAF_AUTO_IP_QUARANTINE" if just_quarantined else f"BLOCK_{rule_id}",
                f"{path} ({incident_id})",
                ip,
                "403_BLOCKED",
            )
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "error": f"Blocked by RakshaCareLink Security Firewall ({rule_id})",
                    "rule": rule_id,
                    "reason": reason,
                    "incident_ref": incident_id,
                },
                extra_headers={"X-WAF-Blocked": rule_id, "X-RateLimit-Remaining": str(remaining)},
            )
            return False
        return True

    def _verify_origin_and_ctype(self, path: str) -> bool:
        origin = (self.headers.get("Origin") or "").strip()
        host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "").strip()
        if origin and host:
            orig_host = (urlparse(origin).netloc or "").lower()
            if orig_host and orig_host != host.lower():
                ip = self._client_ip()
                self.limiter.record_threat_strike(ip)
                self.db.log_audit("ORIGIN_GUARD", "BLOCK_CROSS_ORIGIN", f"{path} ({orig_host})", ip, "403_ORIGIN_MISMATCH")
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-origin mutation blocked by security policy."})
                return False
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length > 0:
            ctype = (self.headers.get("Content-Type") or "").lower()
            if ctype and "application/json" not in ctype:
                self._send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "Content-Type must be application/json"})
                return False
        return True

    def _verify_csrf(self, path: str) -> bool:
        cookie = self._parse_cookies()
        seed_morsel = cookie.get("rc_csrf_seed")
        cookie_seed = seed_morsel.value if seed_morsel else ""
        header_token = self.headers.get("X-CSRF-Token", "").strip()
        if not self.csrf.verify_token(cookie_seed, header_token):
            ip = self._client_ip()
            self.limiter.record_threat_strike(ip)
            self.db.log_audit("CSRF_GUARD", "BLOCK_FORGED_MUTATION", path, ip, "403_CSRF_FAILED")
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "CSRF validation failed. Fetch /api/security/csrf token first."},
            )
            return False
        return True

    def do_GET(self) -> None:
        path, query_str, query = self._resolve_request_target()
        if not self._check_rate_and_waf(path, query_str, None, is_sensitive=False):
            return
        if path.startswith("/api/"):
            self._handle_api_get(path, query)
            return
        self._serve_static(path)

    def do_POST(self) -> None:
        path, query_str, query = self._resolve_request_target()
        if not self._verify_origin_and_ctype(path):
            return
        try:
            body = self._read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        is_auth = path.startswith("/api/auth/") or path == "/api/vault/unlock"
        sensitive = is_auth or path.startswith("/api/vault/") or path in (
            "/api/sos",
            "/api/sos/resolve",
            "/api/sos/cancel-countdown",
            "/api/sos/security",
            "/api/sos/checkin-confirm",
            "/api/scams/release-hold",
            "/api/scams/blocklist/remove",
            "/api/demo/reset",
            "/api/security/verify-chain",
            "/api/workspaces/create",
            "/api/assistant/chat",
        )
        if not self._check_rate_and_waf(
            path,
            query_str,
            body,
            is_sensitive=sensitive,
            is_auth=is_auth,
            allow_pdf=(path == "/api/vault/documents"),
        ):
            return
        if not self._verify_csrf(path):
            return
        self._handle_api_post(path, body, query)

    def do_PATCH(self) -> None:
        path, query_str, query = self._resolve_request_target()
        if not self._verify_origin_and_ctype(path):
            return
        try:
            body = self._read_json()
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        if not self._check_rate_and_waf(path, query_str, body, is_sensitive=True):
            return
        if not self._verify_csrf(path):
            return
        self._handle_api_patch(path, body, query)

    def _block_disallowed_method(self, method_name: str) -> None:
        path, _, _ = self._resolve_request_target()
        ip = self._client_ip()
        incident_id = f"WAF-{secrets.token_hex(4).upper()}"
        self.waf.record_outcome(True, "HTTP_METHOD_BLOCKED")
        self.limiter.record_threat_strike(ip)
        self.db.log_audit("WAF_SHIELD", f"BLOCK_HTTP_{method_name}", f"{path} ({incident_id})", ip, "405_BLOCKED")
        self._send_json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {
                "error": f"Blocked by RakshaCareLink Firewall: HTTP {method_name} method is prohibited.",
                "rule": "HTTP_METHOD_BLOCKED",
                "incident_ref": incident_id,
            },
            extra_headers={"X-WAF-Blocked": "HTTP_METHOD_BLOCKED", "Allow": "GET, POST, PATCH, HEAD"},
        )

    def do_PUT(self) -> None:
        self._block_disallowed_method("PUT")

    def do_DELETE(self) -> None:
        self._block_disallowed_method("DELETE")

    def do_TRACE(self) -> None:
        self._block_disallowed_method("TRACE")

    def do_CONNECT(self) -> None:
        self._block_disallowed_method("CONNECT")

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Allow", "GET, POST, PATCH, HEAD")
        self._apply_common_headers()
        self.end_headers()

    def _handle_api_get(self, path: str, query: dict[str, list[str]]) -> None:
        if path == "/api/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "service": "RakshaCareLink",
                    "waf": "active",
                    "vercel": bool(os.environ.get("VERCEL")),
                },
            )
            return

        if path == "/api/security/csrf":
            cookie = self._parse_cookies()
            existing = cookie.get("rc_csrf_seed")
            seed, token = self.csrf.issue_token(existing.value if existing else None)
            self._send_json(
                HTTPStatus.OK,
                {"csrf_token": token, "waf_active": True, "csp_enforced": True},
                extra_headers={"Set-Cookie": f"rc_csrf_seed={seed}; {self._cookie_suffix()}"},
            )
            return

        if path == "/api/auth/me":
            sess = self._current_session()
            if not sess:
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "authenticated": False,
                        "user": None,
                        "vault_unlocked": False,
                        "remembered_profiles": self._remembered_profiles(),
                    },
                )
                return
            acct = self.auth.get_account_by_id(int(sess["uid"]))
            user_info = acct or {
                "id": int(sess["uid"]),
                "username": sess["usr"],
                "display_name": sess["usr"],
                "space_id": sess["spc"],
                "totp_enabled": False,
                "storage_folder": str(self.auth.get_user_folder(str(sess["usr"]))),
            }
            self._send_json(
                HTTPStatus.OK,
                {
                    "authenticated": True,
                    "user": user_info,
                    "vault_unlocked": bool(self._current_vault_unlock(sess)),
                    "remembered_profiles": self._remembered_profiles(),
                },
            )
            return

        if path == "/api/auth/remembered":
            self._send_json(HTTPStatus.OK, {"profiles": self._remembered_profiles()})
            return

        if path == "/api/auth/profile-backup":
            sess = self._current_session()
            if not sess:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in first to access your permanent profile folder backup."})
                return
            user_db = get_database_for_space(str(sess["spc"]), self.db)
            folder_path = self.auth.sync_permanent_profile_folder(str(sess["usr"]), user_db=user_db, cipher=self.vault_cipher)
            enc_file = Path(folder_path) / "profile_details.enc"
            meta_file = Path(folder_path) / "account_meta.json"
            self._send_json(
                HTTPStatus.OK,
                {
                    "storage_folder": folder_path,
                    "download_filename": f"{sess['usr']}-raksha-permanent-profile.json",
                    "account_meta": json.loads(meta_file.read_text(encoding="utf-8")) if meta_file.exists() else {},
                    "encrypted_profile_blob": enc_file.read_text(encoding="utf-8").strip() if enc_file.exists() else "",
                },
            )
            return

        if path == "/api/vault/status":
            sess = self._current_session()
            if not sess:
                self._send_json(
                    HTTPStatus.OK,
                    {"authenticated": False, "totp_enabled": False, "vault_unlocked": False, "doc_count": 0},
                )
                return
            acct = self.auth.get_account_by_id(int(sess["uid"]))
            user_db = get_database_for_space(str(sess["spc"]), self.db)
            self._send_json(
                HTTPStatus.OK,
                {
                    "authenticated": True,
                    "totp_enabled": bool(acct and acct.get("totp_enabled")),
                    "vault_unlocked": bool(self._current_vault_unlock(sess)),
                    "doc_count": user_db.count_confidential_documents(),
                },
            )
            return

        if path == "/api/vault/documents":
            ctx_vault = self._require_unlocked_vault()
            if ctx_vault is None:
                return
            _, acct, user_db = ctx_vault
            docs = user_db.list_confidential_documents(self.vault_cipher)
            user_db.log_audit("VAULT_2FA_GUARD", "LIST_CONFIDENTIAL_DOCS", acct["username"], self._client_ip(), "OK")
            self._send_json(HTTPStatus.OK, {"documents": docs})
            return

        if path == "/api/vault/documents/view":
            ctx_vault = self._require_unlocked_vault()
            if ctx_vault is None:
                return
            _, acct, user_db = ctx_vault
            raw_id = query.get("id", [""])[0].strip()
            if not raw_id.isdigit():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Valid document id is required."})
                return
            doc = user_db.get_confidential_document(self.vault_cipher, int(raw_id))
            if doc is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Document not found."})
                return
            user_db.log_audit("VAULT_2FA_GUARD", "READ_CONFIDENTIAL_DOC", doc["doc_ref"], self._client_ip(), "OK")
            self._send_json(HTTPStatus.OK, {"document": doc})
            return

        db = self._active_db_or_forbid(query=query)
        if db is None:
            return

        if path == "/api/security/status":
            bundle = db.get_bundle()
            chain = db.verify_audit_chain()
            self._send_json(
                HTTPStatus.OK,
                {
                    "workspace_id": db.space_id,
                    "waf_rules_count": len(WAF_SIGNATURES) + 5,
                    "waf_categories": [r[0] for r in WAF_SIGNATURES] + [
                        "AI_PROMPT_INJECTION",
                        "MALWARE_UPLOAD_GUARD",
                        "HEADER_INJECTION_CRLF",
                        "JSON_DOS_LIMIT",
                        "HTTP_METHOD_BLOCKED",
                    ],
                    "firewall_telemetry": self.waf.get_telemetry(),
                    "rate_limiter": {
                        "general_per_min": self.limiter.general_limit,
                        "sensitive_per_min": self.limiter.sensitive_limit,
                        "auth_per_min": self.limiter.auth_limit,
                        "quarantine_threshold": self.limiter.quarantine_threshold,
                        "active_quarantines": self.limiter.active_quarantine_count(),
                    },
                    "headers_enforced": list(build_security_headers().keys()),
                    "csrf_protection": "HMAC-SHA256 + SameSite=Strict HttpOnly Cookie + Origin Check",
                    "profile_isolation": "PBKDF2-SHA256 (200k) + Microsoft Authenticator 2FA + Encrypt-then-MAC Vault",
                    "audit_chain": chain,
                    "recent_audit_logs": bundle["audit_logs"],
                },
            )
            return

        if path == "/api/scams/blocklist":
            self._send_json(HTTPStatus.OK, {"blocklist": db.get_blocklist()})
            return

        if path == "/api/sos/security":
            self._send_json(HTTPStatus.OK, db.get_sos_security_public())
            return

        if path == "/api/assistant/capabilities":
            self._send_json(HTTPStatus.OK, get_assistant_capabilities())
            return

        if path == "/api/bundle":
            bundle = db.get_bundle()
            bundle["referral_metrics"] = compute_referral_metrics(bundle["referrals"])
            bundle["adherence"] = compute_adherence_traffic_light(bundle["recovery_logs"])
            bundle["first_aid"] = OFFLINE_FIRST_AID
            bundle["helplines"] = NATIONAL_HELPLINES
            bundle["scam_quiz"] = SENIOR_SCAM_QUIZ
            bundle["audit_chain"] = db.verify_audit_chain()
            bundle["fhir_sample"] = build_fhir_r4_bundle(bundle["referrals"][0]) if bundle["referrals"] else None
            self._send_json(HTTPStatus.OK, bundle)
            return

        if path == "/api/pairing-qr.svg":
            if self.auth.is_protected_space(db.space_id):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Private user profiles cannot generate public pairing QR links."})
                return
            raw_host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "rakshacarelink.vercel.app"
            safe_host = re.sub(r"[^a-zA-Z0-9\.\:\-]", "", raw_host) or "rakshacarelink.vercel.app"
            proto = "https" if (self.headers.get("X-Forwarded-Proto") == "https" or ".vercel.app" in safe_host) else "http"
            pair_url = f"{proto}://{safe_host}/?space={db.space_id}"
            self._send_svg(generate_qr_svg(pair_url, module_px=5, quiet_zone=3))
            return

        if path == "/api/referrals/lookup":
            token = query.get("token", [""])[0].strip()
            if not token:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "token or referral code is required"})
                return
            code = token.split("|", 1)[0].strip()
            ref = db.get_referral_by_code(code)
            if ref is not None:
                db.log_audit("ER_TRIAGE", "READ_PHI_REFERRAL", ref["referral_code"], self._client_ip(), "OK")
                self._send_json(
                    HTTPStatus.OK,
                    {"source": "database", "referral": ref, "fhir_bundle": build_fhir_r4_bundle(ref)},
                )
                return
            if "|" in token:
                decoded = decode_sms_token(token)
                db.log_audit("ER_TRIAGE", "DECODE_SMS_TOKEN", decoded["referral_code"], self._client_ip(), "OK")
                self._send_json(HTTPStatus.OK, {"source": "offline_sms_token", "decoded": decoded})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"No referral found for '{token}'"})
            return

        if path == "/api/referrals/qr.svg":
            code = query.get("code", [""])[0].strip()
            ref = db.get_referral_by_code(code) if code else None
            if ref is None:
                bundle = db.get_bundle()
                ref = bundle["referrals"][0] if bundle["referrals"] else None
            if ref is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "No referral available"})
                return
            self._send_svg(generate_qr_svg(ref["sms_token"], module_px=5, quiet_zone=3))
            return

        if path == "/api/referrals/fhir":
            code = query.get("code", [""])[0].strip()
            ref = db.get_referral_by_code(code) if code else None
            if ref is None:
                bundle = db.get_bundle()
                ref = bundle["referrals"][0] if bundle["referrals"] else None
            if ref is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "No referral available"})
                return
            db.log_audit("EHR_BRIDGE", "EXPORT_FHIR_R4", ref["referral_code"], self._client_ip(), "OK")
            self._send_json(HTTPStatus.OK, build_fhir_r4_bundle(ref))
            return

        if path == "/api/ice-qr.svg":
            bundle = db.get_bundle()
            p = bundle["profile"]
            ice_text = (
                f"RAKSHA ICE|{p['full_name']} ({p['age']}y,{p['blood_group']})|"
                f"ABHA:{p['abha_id']}|ALLERGIES:{','.join(p['allergies'])}|"
                f"COND:{','.join(p['chronic_conditions'])}|"
                f"ICE:{p['trusted_contacts'][0]['name']} {p['trusted_contacts'][0]['phone']}"
            )
            self._send_svg(generate_qr_svg(ice_text, module_px=5, quiet_zone=3))
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

    def _handle_api_post(self, path: str, body: dict[str, Any], query: dict[str, list[str]] | None = None) -> None:
        ip = self._client_ip()

        if path == "/api/auth/register":
            ok, msg, code, out = self.auth.register_user(
                str(body.get("username", "")),
                str(body.get("password", "")),
                str(body.get("display_name") or body.get("full_name") or ""),
                self.db,
                profile_seed={
                    "full_name": body.get("full_name") or body.get("display_name"),
                    "age": body.get("age"),
                    "gender": body.get("gender"),
                    "blood_group": body.get("blood_group"),
                    "abha_id": body.get("abha_id"),
                    "village_or_city": body.get("village_or_city"),
                    "allergies": body.get("allergies"),
                    "chronic_conditions": body.get("chronic_conditions"),
                    "caregiver_name": body.get("caregiver_name"),
                    "caregiver_phone": body.get("caregiver_phone"),
                },
                cipher=self.vault_cipher,
                account_category=str(body.get("account_category", "personal")),
            )
            if not ok:
                self._send_json(code, {"error": msg})
                return
            user = out["user"]
            remember_dev = bool(body.get("remember_device", True))
            remember_pw = bool(body.get("remember_password", remember_dev))
            sess_tok = self.sessions.issue_session(user["id"], user["username"], user["space_id"], user["token_version"])
            self.db.log_audit("AUTH_GUARD", "REGISTER_USER_ACCOUNT", user["username"], ip, "CREATED")
            reg_payload: dict[str, Any] = {
                "authenticated": True,
                "user": user,
                "recovery_code": out["recovery_code"],
                "storage_folder": out.get("storage_folder", user.get("storage_folder", "")),
                "remembered_password": remember_pw,
                "message": msg,
            }
            if out.get("totp_setup"):
                setup = out["totp_setup"]
                qr_svg = generate_qr_svg(setup["otpauth_uri"], module_px=5, quiet_zone=3)
                reg_payload["totp_setup"] = {
                    "otpauth_uri": setup["otpauth_uri"],
                    "secret_manual": setup["secret_manual"],
                    "qr_svg": qr_svg,
                }
            cookies_out = [f"rc_auth_session={sess_tok}; {self._cookie_suffix()}; Max-Age=86400"]
            rmb_hdr = self._remembered_cookie_header(user=user, remember=remember_dev)
            if rmb_hdr:
                cookies_out.append(rmb_hdr)
            creds_hdr = self._remembered_creds_cookie_header(username=user["username"], remember_password=remember_pw)
            if creds_hdr:
                cookies_out.append(creds_hdr)
            self._send_json(code, reg_payload, extra_headers={"Set-Cookie": cookies_out})
            return

        if path == "/api/auth/login":
            raw_uname = str(body.get("username", "")).strip().lower()
            raw_pw = str(body.get("password", ""))
            use_saved_pw = bool(body.get("use_saved_password", False)) and not raw_pw
            totp_code = str(body.get("totp_code", "")).strip()
            remember_dev = bool(body.get("remember_device", True))
            remember_pw = bool(body.get("remember_password", remember_dev))

            trusted_ok = False
            if use_saved_pw:
                trusted_ok = self._verify_trusted_password_claim(raw_uname)
                if not trusted_ok:
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"error": "Saved password on this device expired or unavailable. Please type your password manually."},
                    )
                    return

            ok, msg, code, out = self.auth.login_user(
                raw_uname,
                raw_pw,
                cipher=self.vault_cipher,
                trusted_pw_verified=trusted_ok,
            )
            if not ok:
                self.limiter.record_threat_strike(ip)
                self.db.log_audit("AUTH_GUARD", "LOGIN_FAILED", raw_uname[:32], ip, f"{code}_DENIED")
                self._send_json(code, {"error": msg})
                return
            user = out["user"]

            # Enforce BOTH Password + 2FA: if 6-digit Microsoft Authenticator code was provided with login, verify in one flow
            if totp_code:
                ok2, msg2, code2, out2 = self.auth.verify_user_totp(int(user["id"]), totp_code, self.vault_cipher)
                if not ok2:
                    self.limiter.record_threat_strike(ip)
                    self.db.log_audit("AUTH_2FA", "LOGIN_2FA_FAILED", user["username"], ip, f"{code2}_DENIED")
                    self._send_json(code2, {"error": msg2, "requires_2fa": True})
                    return
                user = out2["user"]
                user_db = get_database_for_space(user["space_id"], self.db)
                self.auth.sync_permanent_profile_folder(user["username"], user_db=user_db, cipher=self.vault_cipher)
                sess_tok = self.sessions.issue_session(user["id"], user["username"], user["space_id"], user["token_version"])
                self.db.log_audit("AUTH_2FA", "LOGIN_PW_AND_2FA_VERIFIED", user["username"], ip, "OK")
                cookies_out = [f"rc_auth_session={sess_tok}; {self._cookie_suffix()}; Max-Age=86400"]
                rmb_hdr = self._remembered_cookie_header(user=user, remember=remember_dev)
                if rmb_hdr:
                    cookies_out.append(rmb_hdr)
                creds_hdr = self._remembered_creds_cookie_header(username=user["username"], remember_password=remember_pw)
                if creds_hdr:
                    cookies_out.append(creds_hdr)
                self._send_json(
                    HTTPStatus.OK,
                    {"authenticated": True, "user": user, "message": "Signed in (Password + Microsoft Authenticator 2FA verified)!"},
                    extra_headers={"Set-Cookie": cookies_out},
                )
                return

            pre_tok = self.sessions.issue_session(
                user["id"],
                user["username"],
                user["space_id"],
                user["token_version"],
                ttl_seconds=300,
                purpose="pre_2fa",
            )
            self.db.log_audit("AUTH_GUARD", "LOGIN_2FA_CHALLENGE", user["username"], ip, "PENDING_TOTP")
            step1_payload: dict[str, Any] = {
                "authenticated": False,
                "requires_2fa": True,
                "requires_2fa_activation": bool(out.get("requires_2fa_activation")),
                "factor1_saved_password": trusted_ok,
                "pre_auth_token": pre_tok,
                "username": user["username"],
                "message": msg,
            }
            if out.get("totp_setup"):
                setup = out["totp_setup"]
                step1_payload["totp_setup"] = {
                    "otpauth_uri": setup["otpauth_uri"],
                    "secret_manual": setup["secret_manual"],
                    "qr_svg": generate_qr_svg(setup["otpauth_uri"], module_px=5, quiet_zone=3),
                }
            self._send_json(HTTPStatus.OK, step1_payload)
            return

        if path == "/api/auth/login-2fa":
            pre_tok = str(body.get("pre_auth_token", "")).strip()
            totp_code = str(body.get("totp_code", "")).strip()
            remember_dev = bool(body.get("remember_device", True))
            remember_pw = bool(body.get("remember_password", remember_dev))
            pre = self.sessions.verify_session(pre_tok, expected_purpose="pre_2fa")
            if not pre:
                self.limiter.record_threat_strike(ip)
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "2FA login session expired. Enter password and 2FA code again."})
                return
            ok, msg, code, out = self.auth.verify_user_totp(int(pre["uid"]), totp_code, self.vault_cipher)
            if not ok:
                self.limiter.record_threat_strike(ip)
                self.db.log_audit("AUTH_2FA", "LOGIN_2FA_FAILED", str(pre["usr"]), ip, f"{code}_DENIED")
                self._send_json(code, {"error": msg})
                return
            user = out["user"]
            user_db = get_database_for_space(user["space_id"], self.db)
            self.auth.sync_permanent_profile_folder(user["username"], user_db=user_db, cipher=self.vault_cipher)
            sess_tok = self.sessions.issue_session(user["id"], user["username"], user["space_id"], user["token_version"])
            self.db.log_audit("AUTH_2FA", "LOGIN_2FA_VERIFIED", user["username"], ip, "OK")
            cookies_out = [f"rc_auth_session={sess_tok}; {self._cookie_suffix()}; Max-Age=86400"]
            rmb_hdr = self._remembered_cookie_header(user=user, remember=remember_dev)
            if rmb_hdr:
                cookies_out.append(rmb_hdr)
            creds_hdr = self._remembered_creds_cookie_header(username=user["username"], remember_password=remember_pw)
            if creds_hdr:
                cookies_out.append(creds_hdr)
            self._send_json(
                HTTPStatus.OK,
                {"authenticated": True, "user": user, "message": "Signed in with Password + Microsoft Authenticator 2FA!"},
                extra_headers={"Set-Cookie": cookies_out},
            )
            return

        if path == "/api/auth/remembered/forget":
            clear_all = bool(body.get("all", False))
            only_pw = bool(body.get("only_password", False))
            uname = str(body.get("username", "")).strip().lower()
            cookies_out: list[str] = []
            if only_pw and uname:
                c_hdr = self._remembered_creds_cookie_header(forget_username=uname)
                if c_hdr:
                    cookies_out.append(c_hdr)
                remaining = [
                    {**p, "has_remembered_password": False} if p["username"] == uname else p
                    for p in self._remembered_profiles()
                ]
            else:
                u_hdr = self._remembered_cookie_header(forget_username=None if clear_all else uname, clear_all=clear_all)
                c_hdr = self._remembered_creds_cookie_header(forget_username=None if clear_all else uname, clear_all=clear_all)
                if u_hdr:
                    cookies_out.append(u_hdr)
                if c_hdr:
                    cookies_out.append(c_hdr)
                remaining = [] if clear_all else [p for p in self._remembered_profiles() if p["username"] != uname]
            self._send_json(
                HTTPStatus.OK,
                {"profiles": remaining},
                extra_headers={"Set-Cookie": cookies_out} if cookies_out else None,
            )
            return

        if path == "/api/auth/profile-category":
            sess = self._current_session()
            if not sess:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in first to update your profile category."})
                return
            ok, msg, code, out = self.auth.update_account_category(int(sess["uid"]), str(body.get("account_category", "personal")))
            if not ok:
                self._send_json(code, {"error": msg})
                return
            user_db = get_database_for_space(str(sess["spc"]), self.db)
            self.auth.sync_permanent_profile_folder(str(sess["usr"]), user_db=user_db, cipher=self.vault_cipher)
            self.db.log_audit("AUTH_GUARD", "UPDATE_PROFILE_CATEGORY", str(sess["usr"]), ip, out["user"]["account_category"])
            rmb_hdr = self._remembered_cookie_header(user=out["user"], remember=True, only_if_present=True)
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "message": msg, "user": out["user"]},
                extra_headers={"Set-Cookie": rmb_hdr} if rmb_hdr else None,
            )
            return

        if path == "/api/auth/2fa/setup":
            sess = self._current_session()
            if not sess:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in first to enable Microsoft Authenticator 2FA."})
                return
            ok, msg, code, out = self.auth.setup_totp(int(sess["uid"]), str(body.get("password", "")), self.vault_cipher)
            if not ok:
                self.limiter.record_threat_strike(ip)
                self._send_json(code, {"error": msg})
                return
            qr_svg = generate_qr_svg(out["otpauth_uri"], module_px=5, quiet_zone=3)
            self.db.log_audit("AUTH_2FA", "INITIATE_2FA_SETUP", str(sess["usr"]), ip, "PENDING")
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "message": msg,
                    "otpauth_uri": out["otpauth_uri"],
                    "secret_manual": out["secret_manual"],
                    "qr_svg": qr_svg,
                },
            )
            return

        if path == "/api/auth/2fa/confirm":
            sess = self._current_session()
            if not sess:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in first."})
                return
            ok, msg, code, out = self.auth.confirm_totp(int(sess["uid"]), str(body.get("totp_code", "")), self.vault_cipher)
            if not ok:
                self.limiter.record_threat_strike(ip)
                self._send_json(code, {"error": msg})
                return
            user_db = get_database_for_space(str(sess["spc"]), self.db)
            self.auth.sync_permanent_profile_folder(str(sess["usr"]), user_db=user_db, cipher=self.vault_cipher)
            self.db.log_audit("AUTH_2FA", "ENABLE_MICROSOFT_AUTHENTICATOR_2FA", str(sess["usr"]), ip, "ACTIVE")
            rmb_hdr = self._remembered_cookie_header(user=out["user"], remember=True, only_if_present=True)
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "message": msg, "user": out["user"]},
                extra_headers={"Set-Cookie": rmb_hdr} if rmb_hdr else None,
            )
            return

        if path == "/api/auth/2fa/disable":
            sess = self._current_session()
            if not sess:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in first."})
                return
            ok, msg, code, out = self.auth.disable_totp(
                int(sess["uid"]),
                str(body.get("password", "")),
                str(body.get("totp_code", "")),
                self.vault_cipher,
            )
            if not ok:
                self.limiter.record_threat_strike(ip)
                self._send_json(code, {"error": msg})
                return
            user_db = get_database_for_space(str(sess["spc"]), self.db)
            self.auth.sync_permanent_profile_folder(str(sess["usr"]), user_db=user_db, cipher=self.vault_cipher)
            self.db.log_audit("AUTH_2FA", "DISABLE_2FA", str(sess["usr"]), ip, "DISABLED")
            cookies_out = [f"rc_vault_unlock=; {self._cookie_suffix()}; Max-Age=0"]
            rmb_hdr = self._remembered_cookie_header(user=out["user"], remember=True, only_if_present=True)
            if rmb_hdr:
                cookies_out.append(rmb_hdr)
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "message": msg, "user": out["user"]},
                extra_headers={"Set-Cookie": cookies_out},
            )
            return

        if path == "/api/auth/logout":
            self.db.log_audit("AUTH_GUARD", "LOGOUT_SESSION", "session", ip, "CLEARED")
            raw = json.dumps({"authenticated": False, "logged_out": True}, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Set-Cookie", f"rc_auth_session=; {self._cookie_suffix()}; Max-Age=0")
            self.send_header("Set-Cookie", f"rc_vault_unlock=; {self._cookie_suffix()}; Max-Age=0")
            self._apply_common_headers()
            self.end_headers()
            self.wfile.write(raw)
            return

        if path == "/api/vault/unlock":
            sess = self._current_session()
            if not sess:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in to your private profile first.", "requires_auth": True})
                return
            ok, msg, code, out = self.auth.verify_password_and_totp(
                int(sess["uid"]),
                str(body.get("password", "")),
                str(body.get("totp_code", "")),
                self.vault_cipher,
            )
            if not ok:
                self.limiter.record_threat_strike(ip)
                self.db.log_audit("VAULT_2FA_GUARD", "UNLOCK_FAILED", str(sess["usr"]), ip, f"{code}_DENIED")
                self._send_json(code, {"error": msg, **out})
                return
            user = out["user"]
            v_tok = self.sessions.issue_session(
                user["id"],
                user["username"],
                user["space_id"],
                user["token_version"],
                ttl_seconds=900,
                purpose="vault_unlock",
            )
            user_db = get_database_for_space(str(sess["spc"]), self.db)
            user_db.log_audit("VAULT_2FA_GUARD", "UNLOCK_CONFIDENTIAL_VAULT", user["username"], ip, "UNLOCKED_15M")
            self._send_json(
                HTTPStatus.OK,
                {"vault_unlocked": True, "message": "Confidential Documents Vault unlocked for 15 minutes."},
                extra_headers={"Set-Cookie": f"rc_vault_unlock={v_tok}; {self._cookie_suffix()}; Max-Age=900"},
            )
            return

        if path == "/api/vault/lock":
            self.db.log_audit("VAULT_2FA_GUARD", "LOCK_CONFIDENTIAL_VAULT", "vault", ip, "LOCKED")
            self._send_json(
                HTTPStatus.OK,
                {"vault_unlocked": False, "message": "Confidential Documents Vault locked."},
                extra_headers={"Set-Cookie": f"rc_vault_unlock=; {self._cookie_suffix()}; Max-Age=0"},
            )
            return

        if path == "/api/vault/documents":
            ctx_vault = self._require_unlocked_vault()
            if ctx_vault is None:
                return
            _, acct, user_db = ctx_vault
            try:
                created_doc = user_db.add_confidential_document(self.vault_cipher, body)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            user_db.log_audit("VAULT_2FA_GUARD", "STORE_CONFIDENTIAL_DOC", f"{created_doc['doc_ref']} ({acct['username']})", ip, "ENCRYPTED_OK")
            self._send_json(HTTPStatus.CREATED, {"document": created_doc})
            return

        if path == "/api/vault/documents/delete":
            ctx_vault = self._require_unlocked_vault()
            if ctx_vault is None:
                return
            _, acct, user_db = ctx_vault
            doc_id = body.get("id")
            if not doc_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Document id is required."})
                return
            ok = user_db.delete_confidential_document(int(doc_id))
            if ok:
                user_db.log_audit("VAULT_2FA_GUARD", "DELETE_CONFIDENTIAL_DOC", f"doc_{doc_id} ({acct['username']})", ip, "DELETED")
            self._send_json(HTTPStatus.OK if ok else HTTPStatus.NOT_FOUND, {"deleted": ok})
            return

        if path == "/api/auth/recover":
            ok, msg, code, out = self.auth.recover_password(
                str(body.get("username", "")),
                str(body.get("recovery_code", "")),
                str(body.get("new_password", "")),
            )
            if not ok:
                self.limiter.record_threat_strike(ip)
                self._send_json(code, {"error": msg})
                return
            self.db.log_audit("AUTH_GUARD", "RECOVER_PASSWORD", str(body.get("username", ""))[:32], ip, "OK")
            self._send_json(code, {"ok": True, "message": msg, "recovery_code": out["recovery_code"]})
            return

        if path == "/api/auth/change-password":
            sess = self._current_session()
            if not sess:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in to change your account password."})
                return
            ok, msg, code = self.auth.change_password(
                int(sess["uid"]),
                str(body.get("current_password", "")),
                str(body.get("new_password", "")),
            )
            if not ok:
                self._send_json(code, {"error": msg})
                return
            acct = self.auth.get_account_by_id(int(sess["uid"]))
            new_ver = acct["token_version"] if acct else int(sess.get("ver", 1)) + 1
            sess_tok = self.sessions.issue_session(int(sess["uid"]), sess["usr"], sess["spc"], new_ver)
            self._send_json(
                code,
                {"ok": True, "message": msg},
                extra_headers={"Set-Cookie": f"rc_auth_session={sess_tok}; {self._cookie_suffix()}; Max-Age=86400"},
            )
            return

        db = self._active_db_or_forbid(body, query=query)
        if db is None:
            return

        if path == "/api/workspaces/create":
            raw_code = str(body.get("space_id", "")).strip()
            candidate = sanitize_space_id(raw_code) if raw_code else "DEMO-INDIA"
            if candidate.startswith("USR-") or self.auth.is_protected_space(candidate):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Protected private profile codes (USR-*) cannot be claimed via workspace creation."})
                return
            if candidate == "DEMO-INDIA":
                candidate = f"FAM-{secrets.randbelow(9000) + 1000}"
            ws_db = get_database_for_space(candidate, self.db)
            updates: dict[str, Any] = {}
            if str(body.get("full_name", "")).strip():
                updates["full_name"] = str(body["full_name"]).strip()
            if str(body.get("village_or_city", "")).strip():
                updates["village_or_city"] = str(body["village_or_city"]).strip()
            if str(body.get("blood_group", "")).strip():
                updates["blood_group"] = str(body["blood_group"]).strip()
            if str(body.get("caregiver_phone", "")).strip():
                current = ws_db.get_bundle()["profile"]["trusted_contacts"]
                phone = str(body["caregiver_phone"]).strip()
                if current:
                    current[0] = {**current[0], "name": str(body.get("caregiver_name", "Family Caregiver")).strip() or "Family Caregiver", "phone": phone}
                else:
                    current = [{"name": str(body.get("caregiver_name", "Family Caregiver")).strip() or "Family Caregiver", "relation": "Primary Caregiver", "phone": phone}]
                updates["trusted_contacts"] = current
            if updates:
                ws_db.update_profile(updates)
            ws_db.log_audit("WORKSPACE_ADMIN", "CREATE_PRIVATE_SPACE", ws_db.space_id, ip, "OK")
            self._send_json(
                HTTPStatus.CREATED,
                {
                    "workspace_id": ws_db.space_id,
                    "cloud_kv_configured": bool(ws_db._kv_url and ws_db._kv_token),
                },
            )
            return

        if path == "/api/telemetry/ping":
            lat_val = body.get("latitude")
            lon_val = body.get("longitude")
            try:
                lat_f = float(lat_val) if lat_val is not None and str(lat_val).strip() != "" else None
                lon_f = float(lon_val) if lon_val is not None and str(lon_val).strip() != "" else None
            except (TypeError, ValueError):
                lat_f, lon_f = None, None
            try:
                bat = int(body.get("battery_pct", 85))
            except (TypeError, ValueError):
                bat = 85
            role = str(body.get("device_role", "Mobile Device")).strip()[:64]
            net = str(body.get("network_type", "4G")).strip()[:24]
            loc = str(body.get("location_label", "Mobile GPS Ping")).strip()[:120]
            awake = str(body.get("awake_status", "Awake & Active")).strip()[:64]
            pid = db.record_telemetry(role, bat, net, lat_f, lon_f, loc, awake)
            db.log_audit("DEVICE_MONITOR", "TELEMETRY_PING", role, ip, awake)
            self._send_json(HTTPStatus.CREATED, {"id": pid, "workspace_id": db.space_id})
            return

        if path == "/api/security/verify-chain":
            res = db.verify_audit_chain()
            db.log_audit("SECURITY_AUDITOR", "VERIFY_AUDIT_CHAIN", "audit_logs", ip, "VALID" if res["valid"] else "TAMPERED")
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/scams/classify":
            content = str(body.get("content", "")).strip()
            url_hint = str(body.get("url", "")).strip()
            if not content and not url_hint:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Message text, URL, or screenshot text is required"})
                return
            res = classify_scam_input(
                str(body.get("input_type", "WhatsApp / SMS")),
                content or url_hint,
                url_hint=url_hint,
                screenshot_preview=str(body.get("screenshot_preview", "")),
                blocklist=db.get_blocklist(),
            )
            sid, case_id = db.save_scam_scan(res)
            db.log_audit("RAKSHA_CAP", f"CLASSIFY_{res['verdict'].upper().replace(' ', '_')}", case_id, ip, "OK")
            self._send_json(HTTPStatus.CREATED, {"id": sid, "case_id": case_id, **res})
            return

        if path == "/api/scams/check-caller-apk":
            identifier = str(body.get("identifier", "")).strip()
            if not identifier:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Phone number, SMS header, UPI handle, or .apk filename is required"})
                return
            res = inspect_caller_or_apk(identifier, str(body.get("context", "")), blocklist=db.get_blocklist())
            db.log_audit("CALLER_APK_SHIELD", f"SCREEN_{res['verdict'].upper().replace(' ', '_')}", identifier[:40], ip, "OK")
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/scams/inspect-upi":
            raw_upi = str(body.get("upi_input") or body.get("identifier") or "").strip()
            if not raw_upi:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "UPI URI (upi://pay?...) or UPI ID is required"})
                return
            res = inspect_upi_payload(raw_upi, context=str(body.get("context", "")), blocklist=db.get_blocklist())
            db.log_audit("UPI_GUARD", f"INSPECT_UPI_{res['verdict'].upper().replace(' ', '_')}", (res["vpa"] or raw_upi)[:40], ip, "OK")
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/scams/release-hold":
            sid = body.get("id")
            if not sid:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "id is required"})
                return
            res = db.release_scam_safe_hold(int(sid), pin=str(body.get("pin", "")), client_ip=ip)
            if not res.get("ok"):
                self._send_json(int(res.get("status", 403)), {"error": res.get("error", "Denied")})
                return
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/scams/blocklist":
            val = str(body.get("indicator_value", "")).strip()
            if not val:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "indicator_value is required"})
                return
            item = db.add_blocklist_item(
                str(body.get("indicator_type", "Threat Indicator")),
                val,
                reason=str(body.get("reason", "")),
                added_by=str(body.get("added_by", "Citizen")),
            )
            db.log_audit("THREAT_QUARANTINE", "ADD_BLOCKLIST_ITEM", item["normalized_value"][:40], ip, "BLOCKED")
            self._send_json(HTTPStatus.CREATED, item)
            return

        if path == "/api/scams/blocklist/remove":
            bid = body.get("id")
            if not bid:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "id is required"})
                return
            res = db.remove_blocklist_item(int(bid), pin=str(body.get("pin", "")), client_ip=ip)
            if not res.get("ok"):
                self._send_json(int(res.get("status", 403)), {"error": res.get("error", "Denied")})
                return
            db.log_audit("THREAT_QUARANTINE", "REMOVE_BLOCKLIST_ITEM", f"block_{bid}", ip, "OK")
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/scams/report1930":
            sid = body.get("id")
            if not sid:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "id is required"})
                return
            ok = db.mark_scam_reported(
                int(sid),
                ack_number=str(body.get("ack_number", "")),
                utr=str(body.get("upi_utr", "")),
            )
            if ok:
                db.log_audit("CITIZEN", "FILE_1930_REPORT", f"scan_{sid}", ip, "OK")
            self._send_json(HTTPStatus.OK if ok else HTTPStatus.NOT_FOUND, {"reported_1930": ok})
            return

        if path == "/api/sos":
            bundle = db.get_bundle()
            sos_sec = bundle["sos_security"]
            lat = body.get("latitude")
            lon = body.get("longitude")
            lat_f = float(lat) if lat is not None and str(lat).strip() != "" else None
            lon_f = float(lon) if lon is not None and str(lon).strip() != "" else None
            silent_mode = bool(body.get("silent_mode", sos_sec["silent_default"]))
            redact_medical = bool(body.get("redact_medical", sos_sec["redact_medical_sms"]))
            sos_ref = f"SOS-{secrets.token_hex(2).upper()}"
            loc_label = str(body.get("location_label", bundle["profile"]["village_or_city"])).strip()
            sms_payload = build_sos_sms_payload(
                bundle["profile"],
                loc_label,
                lat_f,
                lon_f,
                redact_medical=redact_medical,
                sos_ref=sos_ref,
            )
            sos_id = db.create_sos(
                str(body.get("trigger_source", "Silent Covert SOS" if silent_mode else "SOS Countdown")),
                lat_f,
                lon_f,
                loc_label,
                sms_payload,
                silent_mode=silent_mode,
                redact_medical=redact_medical,
                sos_ref=sos_ref,
            )
            db.log_audit(
                "CITIZEN_SOS",
                "TRIGGER_SILENT_SOS" if silent_mode else "TRIGGER_EMERGENCY_SOS",
                sos_ref,
                ip,
                "ACTIVE",
            )
            self._send_json(
                HTTPStatus.CREATED,
                {
                    "id": sos_id,
                    "sos_ref": sos_ref,
                    "sms_payload": sms_payload,
                    "silent_mode": silent_mode,
                    "redact_medical": redact_medical,
                },
            )
            return

        if path == "/api/sos/resolve":
            sos_id = body.get("id")
            if not sos_id:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "id is required"})
                return
            res = db.resolve_sos(int(sos_id), pin=str(body.get("pin", "")), client_ip=ip)
            if not res.get("ok"):
                self._send_json(int(res.get("status", 403)), {"error": res.get("error", "Unable to resolve SOS")})
                return
            if not res.get("duress_silent"):
                db.log_audit("CAREGIVER", "RESOLVE_SOS", f"sos_{sos_id}", ip, "RESOLVED")
            self._send_json(
                HTTPStatus.OK,
                {
                    "resolved": True,
                    "masked_safe": bool(res.get("masked_safe")),
                    "duress_silent": bool(res.get("duress_silent")),
                },
            )
            return

        if path == "/api/sos/cancel-countdown":
            lat = body.get("latitude")
            lon = body.get("longitude")
            lat_f = float(lat) if lat is not None and str(lat).strip() != "" else None
            lon_f = float(lon) if lon is not None and str(lon).strip() != "" else None
            res = db.trigger_duress_countdown_cancel(str(body.get("pin", "")), lat=lat_f, lon=lon_f, client_ip=ip)
            if not res.get("ok"):
                self._send_json(int(res.get("status", 403)), {"error": res.get("error", "Invalid Safe-PIN")})
                return
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/sos/security":
            ok, msg, code, sec_pub = db.update_sos_security(body, client_ip=ip)
            payload: dict[str, Any] = {"ok": ok, "message": msg, "sos_security": sec_pub}
            if not ok:
                payload["error"] = msg
            self._send_json(code, payload)
            return

        if path == "/api/sos/checkin-timer":
            try:
                dur = int(body.get("duration_seconds", 300))
            except (TypeError, ValueError):
                dur = 300
            item = db.create_safety_checkin(str(body.get("label", "Safety Check-In Watch")), dur, client_ip=ip)
            self._send_json(HTTPStatus.CREATED, item)
            return

        if path == "/api/sos/checkin-confirm":
            cid = body.get("id")
            if not cid:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "id is required"})
                return
            res = db.confirm_safety_checkin(int(cid), pin=str(body.get("pin", "")), client_ip=ip)
            if not res.get("ok"):
                self._send_json(int(res.get("status", 403)), {"error": res.get("error", "Denied")})
                return
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/sos/checkin-evaluate":
            triggered = db.evaluate_expired_checkins(client_ip=ip)
            self._send_json(HTTPStatus.OK, {"triggered_sos_ids": triggered})
            return

        if path == "/api/assistant/chat":
            msg = str(body.get("message", "")).strip()
            if not msg:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "message is required"})
                return
            out = handle_assistant_chat(db, msg, context=body.get("context") or {}, client_ip=ip)
            if out.get("security_blocked"):
                self.waf.record_outcome(True, "AI_PROMPT_INJECTION")
                self.limiter.record_threat_strike(ip)
            self._send_json(HTTPStatus.OK, out)
            return

        if path == "/api/assistant/tts":
            txt = str(body.get("text", "")).strip()
            if not txt:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "text is required"})
                return
            try:
                spd = float(body.get("speed", 1.0))
            except (TypeError, ValueError):
                spd = 1.0
            res_tts = synthesize_neural_speech(txt, speed=spd)
            if not res_tts:
                self._send_json(HTTPStatus.NOT_IMPLEMENTED, {"error": "Cloud neural TTS not configured; using client natural female voice."})
                return
            audio_bytes, mime = res_tts
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(audio_bytes)))
            self.send_header("Cache-Control", "no-store")
            self._apply_common_headers()
            self.end_headers()
            self.wfile.write(audio_bytes)
            return

        if path == "/api/referrals":
            if not body.get("patient_name") or not body.get("sbar_situation"):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "patient_name and sbar_situation are required"})
                return
            payload = build_referral_payload(body)
            created = db.create_referral(payload)
            if body.get("reserve_bed") and body.get("to_hospital"):
                lock = db.reserve_bed_and_ambulance(
                    created["referral_code"],
                    str(body["to_hospital"]),
                    str(body.get("bed_type", "ICU / CCU Bed")),
                )
                created["bed_reservation"] = lock
            ref = db.get_referral_by_code(created["referral_code"])
            db.log_audit("PHC_CLINICIAN", "CREATE_SBAR_REFERRAL", created["referral_code"], ip, "OK")
            self._send_json(
                HTTPStatus.CREATED,
                {**created, "referral": ref, "fhir_bundle": build_fhir_r4_bundle(ref) if ref else None},
            )
            return

        if path == "/api/referrals/recommend-hospital":
            bundle = db.get_bundle()
            ranked = recommend_hospital(
                bundle["hospital_beds"],
                specialty=str(body.get("specialty", "Emergency")),
                blood_group=str(body.get("blood_group", "O+")),
                is_maternal=bool(body.get("is_maternal", False)),
            )
            self._send_json(HTTPStatus.OK, {"recommendations": ranked})
            return

        if path == "/api/beds/reserve":
            code = str(body.get("referral_code", "")).strip()
            hosp = str(body.get("hospital_name", "")).strip()
            bed_type = str(body.get("bed_type", "ICU / CCU Bed")).strip()
            if not code or not hosp:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "referral_code and hospital_name are required"})
                return
            res = db.reserve_bed_and_ambulance(code, hosp, bed_type)
            if res is None:
                self._send_json(HTTPStatus.CONFLICT, {"error": f"No {bed_type} available at {hosp}"})
                return
            db.log_audit("108_DISPATCH", "LOCK_BED_AND_AMBULANCE", f"{code}@{hosp}", ip, "LOCKED")
            self._send_json(HTTPStatus.CREATED, res)
            return

        if path == "/api/recovery/parse-discharge":
            raw_text = str(body.get("text", "")).strip()
            if not raw_text:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Discharge summary text is required"})
                return
            bundle = db.get_bundle()
            draft = parse_discharge_summary(raw_text, bundle["profile"]["full_name"])
            self._send_json(HTTPStatus.OK, draft)
            return

        if path == "/api/recovery/plans":
            if not body.get("diagnosis") or not body.get("medications"):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "diagnosis and medications are required"})
                return
            pid = db.create_recovery_plan(body)
            db.log_audit("TIER3_MANAGER", "PUBLISH_RECOVERY_PLAN", f"plan_{pid}", ip, "CONFIRMED")
            self._send_json(HTTPStatus.CREATED, {"id": pid})
            return

        if path == "/api/recovery/log":
            tier = int(body.get("tier_level", 1))
            if tier < 2:
                db.log_audit("TIER1_VIEWONLY", "ATTEMPT_LOG_DOSE", str(body.get("med_name", "")), ip, "403_RBAC_DENIED")
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Tier 1 (View-Only) caregivers cannot log doses. Switch to Tier 2 or Tier 3."},
                )
                return
            plan_id = body.get("plan_id")
            med_name = str(body.get("med_name", "")).strip()
            if not plan_id or not med_name:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "plan_id and med_name are required"})
                return
            lid = db.log_recovery_dose(
                int(plan_id),
                med_name,
                str(body.get("status", "taken")),
                str(body.get("logged_by", "Caregiver")),
                tier,
                reason=str(body.get("reason", "")),
            )
            db.log_audit(str(body.get("logged_by", "Caregiver")), "LOG_RECOVERY_DOSE", med_name, ip, "OK")
            self._send_json(HTTPStatus.CREATED, {"id": lid})
            return

        if path == "/api/recovery/vitals":
            for req_field in ("systolic", "diastolic", "spo2", "sugar"):
                if req_field not in body:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"{req_field} is required"})
                    return
            sys_v = int(body["systolic"])
            dia_v = int(body["diastolic"])
            spo2_v = int(body["spo2"])
            sugar_v = int(body["sugar"])
            note = str(body.get("symptom_note", ""))
            zone = evaluate_recovery_vital(sys_v, dia_v, spo2_v, sugar_v, note)
            vid = db.add_recovery_vital(
                {
                    "systolic": sys_v,
                    "diastolic": dia_v,
                    "spo2": spo2_v,
                    "sugar": sugar_v,
                    "weight_kg": float(body.get("weight_kg", 62.0)),
                    "escalation_zone": zone,
                    "symptom_note": note,
                }
            )
            db.log_audit("RECOVERY_MONITOR", f"LOG_VITALS_{zone}", f"vital_{vid}", ip, "OK")
            self._send_json(HTTPStatus.CREATED, {"id": vid, "escalation_zone": zone})
            return

        if path == "/api/demo/reset":
            db.reset_demo_data()
            self._send_json(HTTPStatus.OK, {"reset": True})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

    def _handle_api_patch(self, path: str, body: dict[str, Any], query: dict[str, list[str]] | None = None) -> None:
        ip = self._client_ip()
        db = self._active_db_or_forbid(body, query=query)
        if db is None:
            return
        if path == "/api/referrals/status":
            code = str(body.get("referral_code", "")).strip()
            status = str(body.get("status", "")).strip()
            nack_reason = str(body.get("nack_reason", "")).strip()
            er_notes = str(body.get("er_notes", "")).strip()
            if not code or not status:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "referral_code and status are required"})
                return
            if status == "Redirected / NACK" and not (nack_reason or er_notes):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Mandatory No-Refusal Policy: clinical justification is required to redirect/NACK a referral."},
                )
                return
            ok = db.update_referral_status(code, status, er_notes=er_notes, nack_reason=nack_reason or er_notes)
            if ok:
                action = "NACK_ACCOUNTABILITY_ALERT" if status == "Redirected / NACK" else f"UPDATE_STATUS_{status.upper().replace(' ', '_')}"
                db.log_audit("CITY_ER", action, code, ip, "NACK_LOGGED" if status == "Redirected / NACK" else "OK")
            self._send_json(HTTPStatus.OK if ok else HTTPStatus.NOT_FOUND, {"updated": ok})
            return

        if path == "/api/caregivers/tier":
            mid = body.get("id")
            tier = body.get("tier_level")
            if not mid or tier is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "id and tier_level are required"})
                return
            ok = db.update_caregiver_tier(int(mid), int(tier))
            if ok:
                db.log_audit("PATIENT_ADMIN", "CHANGE_CAREGIVER_TIER", f"member_{mid}->T{tier}", ip, "OK")
            self._send_json(HTTPStatus.OK if ok else HTTPStatus.NOT_FOUND, {"updated": ok})
            return

        if path == "/api/profile":
            db.update_profile(body)
            sess = self._current_session()
            if sess and str(sess["spc"]) == db.space_id:
                self.auth.sync_permanent_profile_folder(str(sess["usr"]), user_db=db, cipher=self.vault_cipher)
            db.log_audit("PATIENT_ADMIN", "UPDATE_PHI_PROFILE", "citizen_profile", ip, "OK")
            self._send_json(HTTPStatus.OK, {"updated": True})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

    def _serve_static(self, raw_path: str) -> None:
        clean = raw_path.split("?", 1)[0].lstrip("/")
        if not clean:
            clean = "index.html"
        target = (self.public_dir / clean).resolve()
        public_root = self.public_dir.resolve()
        if not str(target).startswith(str(public_root)):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden"})
            return
        if target.is_dir():
            target = target / "index.html"
        if not target.exists():
            target = public_root / "index.html"

        data = target.read_bytes()
        mime, _ = mimetypes.guess_type(str(target))
        if target.name == "manifest.webmanifest":
            mime = "application/manifest+json"
        mime = mime or "application/octet-stream"

        self.send_response(HTTPStatus.OK)
        self.send_header(
            "Content-Type",
            f"{mime}; charset=utf-8" if mime.startswith("text/") or "json" in mime or "javascript" in mime else mime,
        )
        self.send_header("Content-Length", str(len(data)))
        self._apply_common_headers()
        if target.name == "sw.js":
            self.send_header("Service-Worker-Allowed", "/")
            self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)


def create_server(
    host: str = "0.0.0.0",
    port: int = 8090,
    db_path: str | Path | None = None,
    public_dir: str | Path | None = None,
    general_rate_limit: int = 180,
    sensitive_rate_limit: int = 40,
    quarantine_threshold: int = 10,
) -> ThreadingHTTPServer:
    pub = Path(public_dir or PUBLIC_DIR)
    db = Database(db_path=db_path)
    perm_dir = Path(db.db_path).parent / "permanent_profiles"
    key_dir = perm_dir / ".keys"
    server = ThreadingHTTPServer((host, port), RakshaCareLinkHandler)
    server.db = db  # type: ignore[attr-defined]
    server.auth = AuthRegistry(Path(db.db_path).parent / "raksha_auth_accounts.db", profiles_dir=perm_dir)  # type: ignore[attr-defined]
    server.public_dir = pub  # type: ignore[attr-defined]
    server.waf = WAFEngine()  # type: ignore[attr-defined]
    server.limiter = SlidingWindowRateLimiter(  # type: ignore[attr-defined]
        general_limit=general_rate_limit,
        sensitive_limit=sensitive_rate_limit,
        quarantine_threshold=quarantine_threshold,
    )
    server.csrf = CSRFManager(key_dir=key_dir)  # type: ignore[attr-defined]
    server.sessions = SessionTokenManager(key_dir=key_dir)  # type: ignore[attr-defined]
    server.vault_cipher = VaultCipher(key_dir=key_dir)  # type: ignore[attr-defined]
    return server
