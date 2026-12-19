"""Cryptographic Multi-User Account Registry & Anti-IDOR Isolation Store."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import urllib.error
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from .db import Database, get_database_for_space, utc_now_iso
from .security import (
    VaultCipher,
    build_otpauth_uri,
    generate_totp_secret,
    hash_password,
    validate_password_strength,
    verify_password,
    verify_totp_code,
)

RESERVED_USERNAMES = {"admin", "root", "system", "demo", "demo-india", "support", "raksha", "null", "undefined"}
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,29}$")
PROFILE_CATEGORIES = ("senior", "caregiver", "clinician", "personal", "emergency_ice")
_AVATAR_PALETTE = ("#163b84", "#0f766e", "#3730a3", "#9f1239", "#b45309", "#0369a1")


def normalize_profile_category(raw: str | None) -> str:
    clean = str(raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    return clean if clean in PROFILE_CATEGORIES else "personal"


def _avatar_color(username: str) -> str:
    idx = sum(ord(ch) for ch in str(username or "").lower()) % len(_AVATAR_PALETTE)
    return _AVATAR_PALETTE[idx]


class AuthRegistry:
    """Thread-safe isolated user credential store with PBKDF2-SHA256, permanent folders, and optional Upstash cloud sync."""

    def __init__(self, auth_db_path: str | Path | None = None, profiles_dir: str | Path | None = None) -> None:
        if auth_db_path is not None:
            self.db_path = Path(auth_db_path)
        elif os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
            self.db_path = Path("/tmp/raksha_auth_accounts.db")
        else:
            env_dir = (os.environ.get("RAKSHA_PERMANENT_DIR") or "").strip()
            base_dir = Path(env_dir) if env_dir else (Path(__file__).resolve().parent.parent / "data")
            self.db_path = base_dir / "raksha_auth_accounts.db"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.profiles_dir = Path(profiles_dir) if profiles_dir is not None else (self.db_path.parent / "permanent_profiles")
        self.profiles_dir.mkdir(parents=True, exist_ok=True)
        self._kv_url = (
            os.environ.get("UPSTASH_REDIS_REST_URL")
            or os.environ.get("KV_REST_API_URL")
            or ""
        ).rstrip("/")
        self._kv_token = (
            os.environ.get("UPSTASH_REDIS_REST_TOKEN")
            or os.environ.get("KV_REST_API_TOKEN")
            or ""
        ).strip()
        if not self.db_path.exists():
            self.cloud_pull()
        self._init_schema()

    def _kv_key(self) -> str:
        return "raksha_auth_accounts_v1"

    def cloud_pull(self) -> bool:
        if not self._kv_url or not self._kv_token:
            return False
        req = urllib.request.Request(
            f"{self._kv_url}/get/{self._kv_key()}",
            headers={"Authorization": f"Bearer {self._kv_token}"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                b64 = data.get("result")
                if isinstance(b64, str) and len(b64) > 100:
                    tmp = self.db_path.with_suffix(".db.tmp")
                    tmp.write_bytes(base64.b64decode(b64))
                    tmp.replace(self.db_path)
                    return True
        except (urllib.error.URLError, ValueError, TimeoutError, OSError):
            return False
        return False

    def cloud_push(self) -> bool:
        if not self._kv_url or not self._kv_token or not self.db_path.exists():
            return False
        b64 = base64.b64encode(self.db_path.read_bytes()).decode("ascii")
        payload = json.dumps(["SET", self._kv_key(), b64]).encode("utf-8")
        req = urllib.request.Request(
            self._kv_url,
            data=payload,
            headers={"Authorization": f"Bearer {self._kv_token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                return resp.status == 200
        except (urllib.error.URLError, TimeoutError, OSError):
            return False

    @contextmanager
    def connect(self, sync_cloud: bool = False) -> Iterator[sqlite3.Connection]:
        if sync_cloud and self._kv_url and self._kv_token:
            self.cloud_pull()
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        committed = False
        try:
            yield conn
            conn.commit()
            committed = True
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
            if sync_cloud and committed and self._kv_url and self._kv_token:
                self.cloud_push()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_accounts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    space_id TEXT NOT NULL UNIQUE,
                    pw_salt TEXT NOT NULL,
                    pw_hash TEXT NOT NULL,
                    recovery_salt TEXT NOT NULL,
                    recovery_hash TEXT NOT NULL,
                    token_version INTEGER NOT NULL DEFAULT 1,
                    failed_logins INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT NOT NULL DEFAULT '',
                    totp_enabled INTEGER NOT NULL DEFAULT 0,
                    totp_secret_enc TEXT NOT NULL DEFAULT '',
                    totp_pending_enc TEXT NOT NULL DEFAULT '',
                    totp_last_step INTEGER NOT NULL DEFAULT -1,
                    totp_failed_attempts INTEGER NOT NULL DEFAULT 0,
                    totp_locked_until TEXT NOT NULL DEFAULT '',
                    account_category TEXT NOT NULL DEFAULT 'personal',
                    created_at TEXT NOT NULL,
                    last_login_at TEXT NOT NULL DEFAULT ''
                );
                """
            )
            cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(user_accounts)").fetchall()}
            migrations = [
                ("totp_enabled", "INTEGER NOT NULL DEFAULT 0"),
                ("totp_secret_enc", "TEXT NOT NULL DEFAULT ''"),
                ("totp_pending_enc", "TEXT NOT NULL DEFAULT ''"),
                ("totp_last_step", "INTEGER NOT NULL DEFAULT -1"),
                ("totp_failed_attempts", "INTEGER NOT NULL DEFAULT 0"),
                ("totp_locked_until", "TEXT NOT NULL DEFAULT ''"),
                ("account_category", "TEXT NOT NULL DEFAULT 'personal'"),
            ]
            for col_name, col_def in migrations:
                if col_name not in cols:
                    conn.execute(f"ALTER TABLE user_accounts ADD COLUMN {col_name} {col_def}")

    def get_user_folder(self, username: str) -> Path:
        clean = re.sub(r"[^a-z0-9._-]", "", str(username or "").strip().lower()) or "user"
        return self.profiles_dir / clean

    def _public_user(self, row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        clean_usr = str(row["username"])
        raw_cat = row["account_category"] if "account_category" in row.keys() else "personal"
        return {
            "id": int(row["id"]),
            "username": clean_usr,
            "display_name": str(row["display_name"]),
            "space_id": str(row["space_id"]),
            "token_version": int(row["token_version"]),
            "totp_enabled": bool(int(row["totp_enabled"] or 0)),
            "account_category": normalize_profile_category(raw_cat),
            "avatar_color": _avatar_color(clean_usr),
            "storage_folder": str(self.get_user_folder(clean_usr)),
            "created_at": str(row["created_at"]),
            "last_login_at": str(row["last_login_at"] or ""),
        }

    def get_account_by_id(self, user_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM user_accounts WHERE id = ?", (int(user_id),)).fetchone()
            return self._public_user(row) if row else None

    def get_account_by_username(self, username: str) -> dict[str, Any] | None:
        clean = str(username or "").strip().lower()
        if not USERNAME_RE.fullmatch(clean):
            return None
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM user_accounts WHERE username = ?", (clean,)).fetchone()
            return self._public_user(row) if row else None

    def get_account_pw_fingerprint(self, username: str) -> dict[str, Any] | None:
        """Internal backend helper returning password-hash digest fingerprint for trusted-device cookie validation."""
        clean = str(username or "").strip().lower()
        if not USERNAME_RE.fullmatch(clean):
            return None
        with self.connect() as conn:
            row = conn.execute("SELECT id, username, pw_hash, token_version FROM user_accounts WHERE username = ?", (clean,)).fetchone()
            if row is None:
                return None
            return {
                "id": int(row["id"]),
                "username": str(row["username"]),
                "token_version": int(row["token_version"]),
                "pw_fp": hashlib.sha256(str(row["pw_hash"]).encode("utf-8")).hexdigest()[:32],
            }

    def sync_permanent_profile_folder(
        self,
        username: str,
        user_db: Database | None = None,
        cipher: VaultCipher | None = None,
    ) -> str:
        """Persist non-sensitive account identity metadata + encrypted profile details into the user's permanent folder."""
        clean = str(username or "").strip().lower()
        if not USERNAME_RE.fullmatch(clean):
            return ""
        acct = self.get_account_by_username(clean)
        if acct is None:
            return ""
        folder = self.get_user_folder(clean)
        folder.mkdir(parents=True, exist_ok=True)
        meta = {
            "username": acct["username"],
            "display_name": acct["display_name"],
            "account_category": acct["account_category"],
            "avatar_color": acct["avatar_color"],
            "totp_enabled": acct["totp_enabled"],
            "folder_path": str(folder),
            "created_at": acct["created_at"],
            "last_login_at": acct["last_login_at"],
            "updated_at": utc_now_iso(),
        }
        meta_path = folder / "account_meta.json"
        tmp_meta = folder / "account_meta.tmp"
        tmp_meta.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp_meta.replace(meta_path)

        if user_db is not None and cipher is not None:
            profile_data = user_db.get_bundle().get("profile", {})
            snapshot = {
                "username": acct["username"],
                "space_id": acct["space_id"],
                "display_name": acct["display_name"],
                "profile": profile_data,
                "synced_at": utc_now_iso(),
            }
            enc_blob = cipher.encrypt_text(
                json.dumps(snapshot, ensure_ascii=False),
                context=f"perm_profile:{acct['username']}",
            )
            enc_path = folder / "profile_details.enc"
            tmp_enc = folder / "profile_details.tmp"
            tmp_enc.write_text(enc_blob, encoding="utf-8")
            tmp_enc.replace(enc_path)
            try:
                os.chmod(enc_path, 0o600)
            except OSError:
                pass
        return str(folder)

    def read_permanent_profile_backup(self, username: str, cipher: VaultCipher) -> dict[str, Any] | None:
        """Read and verify the encrypted profile snapshot from a user's permanent folder (authenticated caller only)."""
        clean = str(username or "").strip().lower()
        enc_path = self.get_user_folder(clean) / "profile_details.enc"
        if not enc_path.exists():
            return None
        token = enc_path.read_text(encoding="utf-8").strip()
        raw = cipher.decrypt_text(token, context=f"perm_profile:{clean}")
        if not raw:
            return None
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
        except ValueError:
            return None

    def update_account_category(self, user_id: int, account_category: str) -> tuple[bool, str, int, dict[str, Any]]:
        clean_cat = normalize_profile_category(account_category)
        with self.connect(sync_cloud=True) as conn:
            row = conn.execute("SELECT id FROM user_accounts WHERE id = ?", (int(user_id),)).fetchone()
            if row is None:
                return False, "Account not found.", 404, {}
            conn.execute("UPDATE user_accounts SET account_category = ? WHERE id = ?", (clean_cat, int(user_id)))
            updated = conn.execute("SELECT * FROM user_accounts WHERE id = ?", (int(user_id),)).fetchone()
            return True, f"Profile category updated to {clean_cat}.", 200, {"user": self._public_user(updated)}

    def is_protected_space(self, space_id: str) -> bool:
        clean = str(space_id or "").strip().upper()
        if clean.startswith("USR-"):
            return True
        with self.connect() as conn:
            row = conn.execute("SELECT id FROM user_accounts WHERE UPPER(space_id) = ?", (clean,)).fetchone()
            return row is not None

    def register_user(
        self,
        username: str,
        password: str,
        display_name: str,
        default_db: Database,
        profile_seed: dict[str, Any] | None = None,
        cipher: VaultCipher | None = None,
        account_category: str = "personal",
    ) -> tuple[bool, str, int, dict[str, Any]]:
        clean_user = str(username or "").strip().lower()
        if not USERNAME_RE.fullmatch(clean_user) or clean_user in RESERVED_USERNAMES:
            return False, "Username must be 3-30 lowercase letters, digits, '.', '_', or '-'.", 400, {}

        ok_pw, pw_msg = validate_password_strength(password)
        if not ok_pw:
            return False, pw_msg, 400, {}

        clean_name = str(display_name or "").strip() or clean_user
        clean_cat = normalize_profile_category(account_category)
        now = utc_now_iso()
        space_id = f"USR-{secrets.token_hex(6).upper()}"
        pw_salt, pw_hash = hash_password(password)
        raw_recovery = f"RCV-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
        rec_salt, rec_hash = hash_password(raw_recovery)

        totp_setup: dict[str, str] | None = None
        with self.connect(sync_cloud=True) as conn:
            if conn.execute("SELECT id FROM user_accounts WHERE username = ?", (clean_user,)).fetchone():
                return False, "An account with that username already exists.", 409, {}
            while conn.execute("SELECT id FROM user_accounts WHERE space_id = ?", (space_id,)).fetchone():
                space_id = f"USR-{secrets.token_hex(6).upper()}"
            cur = conn.execute(
                """
                INSERT INTO user_accounts (
                    username, display_name, space_id, pw_salt, pw_hash,
                    recovery_salt, recovery_hash, token_version, failed_logins, locked_until,
                    account_category, created_at, last_login_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, '', ?, ?, ?)
                """,
                (clean_user, clean_name[:80], space_id, pw_salt, pw_hash, rec_salt, rec_hash, clean_cat, now, now),
            )
            user_id = int(cur.lastrowid)
            if cipher is not None:
                totp_secret = generate_totp_secret()
                enc_pending = cipher.encrypt_text(totp_secret, context=f"totp:{user_id}")
                conn.execute("UPDATE user_accounts SET totp_pending_enc = ? WHERE id = ?", (enc_pending, user_id))
                totp_setup = {
                    "otpauth_uri": build_otpauth_uri(clean_user, totp_secret, issuer="RakshaCareLink"),
                    "secret_manual": totp_secret,
                }
            user_row = conn.execute("SELECT * FROM user_accounts WHERE id = ?", (user_id,)).fetchone()

        # Provision an isolated personal database free of any other user's or demo's medical/scam data
        user_db = get_database_for_space(space_id, default_db)
        seed = dict(profile_seed or {})
        seed.setdefault("full_name", clean_name[:80])
        user_db.initialize_private_user_profile(seed)
        user_db.log_audit("AUTH_GUARD", "REGISTER_PRIVATE_PROFILE", clean_user, "local", "ISOLATED_OK")
        storage_folder = self.sync_permanent_profile_folder(clean_user, user_db=user_db, cipher=cipher)

        payload: dict[str, Any] = {
            "user": self._public_user(user_row),
            "recovery_code": raw_recovery,
            "storage_folder": storage_folder,
        }
        if totp_setup is not None:
            payload["totp_setup"] = totp_setup
        return (
            True,
            "Private isolated profile created! Activate Microsoft Authenticator 2FA to block unauthorized logins.",
            201,
            payload,
        )

    def login_user(
        self,
        username: str,
        password: str = "",
        cipher: VaultCipher | None = None,
        trusted_pw_verified: bool = False,
    ) -> tuple[bool, str, int, dict[str, Any]]:
        clean_user = str(username or "").strip().lower()
        pw = str(password or "")
        if not clean_user or (not pw and not trusted_pw_verified):
            return False, "Username and password are required.", 400, {}

        with self.connect(sync_cloud=True) as conn:
            row = conn.execute("SELECT * FROM user_accounts WHERE username = ?", (clean_user,)).fetchone()
            if row is None:
                return False, "Invalid username or password.", 401, {}

            now_dt = datetime.now(timezone.utc)
            locked_until = str(row["locked_until"] or "")
            if locked_until:
                try:
                    if datetime.fromisoformat(locked_until) > now_dt:
                        return False, "Account temporarily locked due to repeated failed logins. Try again in 5 minutes.", 429, {}
                except ValueError:
                    pass

            if not trusted_pw_verified and not verify_password(pw, row["pw_salt"], row["pw_hash"]):
                fails = int(row["failed_logins"] or 0) + 1
                new_lock = (now_dt + timedelta(minutes=5)).replace(microsecond=0).isoformat() if fails >= 5 else ""
                conn.execute(
                    "UPDATE user_accounts SET failed_logins = ?, locked_until = ? WHERE id = ?",
                    (fails, new_lock, row["id"]),
                )
                msg = (
                    "Too many failed attempts. Account locked for 5 minutes."
                    if fails >= 5
                    else f"Invalid username or password ({fails}/5 attempts)."
                )
                return False, msg, 429 if fails >= 5 else 401, {}

            conn.execute(
                "UPDATE user_accounts SET failed_logins = 0, locked_until = '' WHERE id = ?",
                (row["id"],),
            )

            # Enforce BOTH Password and Microsoft Authenticator 2FA on every Private Profile login
            if int(row["totp_enabled"] or 0) == 1 and str(row["totp_secret_enc"] or ""):
                return (
                    True,
                    "Password verified. Enter the 6-digit Microsoft Authenticator code (both password & 2FA are required).",
                    200,
                    {"user": self._public_user(row), "requires_2fa": True, "requires_2fa_activation": False},
                )

            out_payload: dict[str, Any] = {
                "user": self._public_user(row),
                "requires_2fa": True,
                "requires_2fa_activation": True,
            }
            if cipher is not None:
                pending_enc = str(row["totp_pending_enc"] or "")
                secret = cipher.decrypt_text(pending_enc, context=f"totp:{int(row['id'])}") if pending_enc else None
                if not secret:
                    secret = generate_totp_secret()
                    enc_pending = cipher.encrypt_text(secret, context=f"totp:{int(row['id'])}")
                    conn.execute("UPDATE user_accounts SET totp_pending_enc = ? WHERE id = ?", (enc_pending, row["id"]))
                out_payload["totp_setup"] = {
                    "otpauth_uri": build_otpauth_uri(str(row["username"]), secret, issuer="RakshaCareLink"),
                    "secret_manual": secret,
                }
            return (
                True,
                "Password verified! Scan/open Microsoft Authenticator and enter your 6-digit code to finish sign-in.",
                200,
                out_payload,
            )

    def recover_password(self, username: str, recovery_code: str, new_password: str) -> tuple[bool, str, int, dict[str, Any]]:
        clean_user = str(username or "").strip().lower()
        code = str(recovery_code or "").strip().upper()
        ok_pw, pw_msg = validate_password_strength(new_password)
        if not ok_pw:
            return False, pw_msg, 400, {}

        with self.connect(sync_cloud=True) as conn:
            row = conn.execute("SELECT * FROM user_accounts WHERE username = ?", (clean_user,)).fetchone()
            if row is None or not verify_password(code, row["recovery_salt"], row["recovery_hash"]):
                return False, "Invalid username or recovery code.", 403, {}

            pw_salt, pw_hash = hash_password(new_password)
            next_rec = f"RCV-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
            rec_salt, rec_hash = hash_password(next_rec)
            conn.execute(
                """
                UPDATE user_accounts
                SET pw_salt = ?, pw_hash = ?, recovery_salt = ?, recovery_hash = ?,
                    token_version = token_version + 1, failed_logins = 0, locked_until = ''
                WHERE id = ?
                """,
                (pw_salt, pw_hash, rec_salt, rec_hash, row["id"]),
            )
            return True, "Password reset complete. Save your new recovery code safely.", 200, {"recovery_code": next_rec}

    def change_password(self, user_id: int, current_password: str, new_password: str) -> tuple[bool, str, int]:
        ok_pw, pw_msg = validate_password_strength(new_password)
        if not ok_pw:
            return False, pw_msg, 400
        with self.connect(sync_cloud=True) as conn:
            row = conn.execute("SELECT * FROM user_accounts WHERE id = ?", (int(user_id),)).fetchone()
            if row is None or not verify_password(current_password, row["pw_salt"], row["pw_hash"]):
                return False, "Current password is incorrect.", 403
            pw_salt, pw_hash = hash_password(new_password)
            conn.execute(
                "UPDATE user_accounts SET pw_salt = ?, pw_hash = ?, token_version = token_version + 1 WHERE id = ?",
                (pw_salt, pw_hash, row["id"]),
            )
            return True, "Password changed and older sessions invalidated.", 200

    def setup_totp(self, user_id: int, password: str, cipher: VaultCipher) -> tuple[bool, str, int, dict[str, Any]]:
        with self.connect(sync_cloud=True) as conn:
            row = conn.execute("SELECT * FROM user_accounts WHERE id = ?", (int(user_id),)).fetchone()
            if row is None:
                return False, "Account not found.", 404, {}
            if not verify_password(password, row["pw_salt"], row["pw_hash"]):
                return False, "Current password is required to configure Microsoft Authenticator 2FA.", 403, {}
            secret = generate_totp_secret()
            enc_pending = cipher.encrypt_text(secret, context=f"totp:{int(user_id)}")
            conn.execute("UPDATE user_accounts SET totp_pending_enc = ? WHERE id = ?", (enc_pending, row["id"]))
            uri = build_otpauth_uri(str(row["username"]), secret, issuer="RakshaCareLink")
            return True, "Scan this QR code in Microsoft Authenticator and enter the 6-digit code to activate.", 200, {
                "otpauth_uri": uri,
                "secret_manual": secret,
            }

    def confirm_totp(self, user_id: int, code: str, cipher: VaultCipher) -> tuple[bool, str, int, dict[str, Any]]:
        with self.connect(sync_cloud=True) as conn:
            row = conn.execute("SELECT * FROM user_accounts WHERE id = ?", (int(user_id),)).fetchone()
            if row is None:
                return False, "Account not found.", 404, {}
            pending_enc = str(row["totp_pending_enc"] or "")
            secret = cipher.decrypt_text(pending_enc, context=f"totp:{int(user_id)}") if pending_enc else None
            if not secret:
                return False, "No pending 2FA setup found. Start setup first.", 400, {}
            ok, step = verify_totp_code(secret, code)
            if not ok:
                return False, "Invalid 6-digit Microsoft Authenticator code. Ensure device time is synced.", 403, {}
            active_enc = cipher.encrypt_text(secret, context=f"totp:{int(user_id)}")
            conn.execute(
                """
                UPDATE user_accounts
                SET totp_enabled = 1, totp_secret_enc = ?, totp_pending_enc = '',
                    totp_last_step = ?, totp_failed_attempts = 0, totp_locked_until = ''
                WHERE id = ?
                """,
                (active_enc, int(step), row["id"]),
            )
            updated = conn.execute("SELECT * FROM user_accounts WHERE id = ?", (row["id"],)).fetchone()
            return True, "Microsoft Authenticator Two-Factor Authentication is now ACTIVE!", 200, {"user": self._public_user(updated)}

    def _verify_totp_conn(self, conn: sqlite3.Connection, row: sqlite3.Row, code: str, cipher: VaultCipher) -> tuple[bool, str, int]:
        is_active = int(row["totp_enabled"] or 0) == 1 and bool(str(row["totp_secret_enc"] or ""))
        pending_enc = str(row["totp_pending_enc"] or "")
        if not is_active and not pending_enc:
            return False, "Microsoft Authenticator 2FA setup is missing for this account.", 403
        now_dt = datetime.now(timezone.utc)
        locked_until = str(row["totp_locked_until"] or "")
        if locked_until:
            try:
                if datetime.fromisoformat(locked_until) > now_dt:
                    return False, "2FA temporarily locked due to repeated invalid codes. Try again in 5 minutes.", 429
            except ValueError:
                pass
        enc_source = str(row["totp_secret_enc"]) if is_active else pending_enc
        secret = cipher.decrypt_text(enc_source, context=f"totp:{int(row['id'])}")
        if not secret:
            return False, "2FA secret verification error. Reconfigure authenticator.", 500
        last_step = int(row["totp_last_step"]) if (is_active and row["totp_last_step"] is not None) else -1
        ok, matched_step = verify_totp_code(secret, code, last_used_step=last_step if last_step >= 0 else None)
        if not ok:
            fails = int(row["totp_failed_attempts"] or 0) + 1
            new_lock = (now_dt + timedelta(minutes=5)).replace(microsecond=0).isoformat() if fails >= 5 else ""
            conn.execute(
                "UPDATE user_accounts SET totp_failed_attempts = ?, totp_locked_until = ? WHERE id = ?",
                (fails, new_lock, row["id"]),
            )
            msg = (
                "Too many invalid 2FA codes. 2FA locked for 5 minutes."
                if fails >= 5
                else f"Invalid or already-used Microsoft Authenticator code ({fails}/5 attempts)."
            )
            return False, msg, 429 if fails >= 5 else 403
        if is_active:
            conn.execute(
                "UPDATE user_accounts SET totp_failed_attempts = 0, totp_locked_until = '', totp_last_step = ?, last_login_at = ? WHERE id = ?",
                (int(matched_step), utc_now_iso(), row["id"]),
            )
        else:
            active_enc = cipher.encrypt_text(secret, context=f"totp:{int(row['id'])}")
            conn.execute(
                """
                UPDATE user_accounts
                SET totp_enabled = 1, totp_secret_enc = ?, totp_pending_enc = '',
                    totp_last_step = ?, totp_failed_attempts = 0, totp_locked_until = '', last_login_at = ?
                WHERE id = ?
                """,
                (active_enc, int(matched_step), utc_now_iso(), row["id"]),
            )
        return True, "2FA verified.", 200

    def verify_user_totp(self, user_id: int, code: str, cipher: VaultCipher) -> tuple[bool, str, int, dict[str, Any]]:
        with self.connect(sync_cloud=True) as conn:
            row = conn.execute("SELECT * FROM user_accounts WHERE id = ?", (int(user_id),)).fetchone()
            if row is None:
                return False, "Account not found.", 404, {}
            ok, msg, status = self._verify_totp_conn(conn, row, code, cipher)
            if not ok:
                return False, msg, status, {}
            updated = conn.execute("SELECT * FROM user_accounts WHERE id = ?", (row["id"],)).fetchone()
            return True, "Two-factor authentication verified.", 200, {"user": self._public_user(updated)}

    def verify_password_and_totp(
        self,
        user_id: int,
        password: str,
        code: str,
        cipher: VaultCipher,
    ) -> tuple[bool, str, int, dict[str, Any]]:
        with self.connect(sync_cloud=True) as conn:
            row = conn.execute("SELECT * FROM user_accounts WHERE id = ?", (int(user_id),)).fetchone()
            if row is None:
                return False, "Account not found.", 404, {}
            if not verify_password(password, row["pw_salt"], row["pw_hash"]):
                return False, "Invalid account password.", 403, {}
            if int(row["totp_enabled"] or 0) != 1:
                return False, "Microsoft Authenticator 2FA must be enabled before unlocking Confidential Documents.", 403, {"requires_2fa_setup": True}
            ok, msg, status = self._verify_totp_conn(conn, row, code, cipher)
            if not ok:
                return False, msg, status, {}
            updated = conn.execute("SELECT * FROM user_accounts WHERE id = ?", (row["id"],)).fetchone()
            return True, "Password and Microsoft Authenticator 2FA verified.", 200, {"user": self._public_user(updated)}

    def disable_totp(self, user_id: int, password: str, code: str, cipher: VaultCipher) -> tuple[bool, str, int, dict[str, Any]]:
        return (
            False,
            "Two-Factor Authentication is mandatory for Private Profiles (both password and Microsoft Authenticator are required). Use 'Generate / Refresh Authenticator QR' to switch devices.",
            403,
            {},
        )
