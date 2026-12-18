"""SQLite persistence layer with blood bank stock, maternal referrals, ACK/NACK accountability, caller/APK checks, recovery reconciliation & vitals."""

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

from .engines import build_sos_sms_payload, normalize_threat_indicator
from .security import (
    VaultCipher,
    compute_audit_hash,
    compute_evidence_seal,
    compute_sos_verification,
    hash_pin,
    validate_pin_format,
    verify_pin,
)

_ENV_PERM_DIR = (os.environ.get("RAKSHA_PERMANENT_DIR") or "").strip()
DEFAULT_DB_PATH = (
    Path("/tmp/raksha_carelink.db")
    if (os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))
    else ((Path(_ENV_PERM_DIR) / "raksha_carelink.db") if _ENV_PERM_DIR else (Path(__file__).resolve().parent.parent / "data" / "raksha_carelink.db"))
)


def sanitize_space_id(raw: str | None) -> str:
    """Normalize a multi-family / clinic workspace code safely."""
    if not raw:
        return "DEMO-INDIA"
    cleaned = re.sub(r"[^A-Z0-9\-]", "", raw.strip().upper())[:24]
    return cleaned if len(cleaned) >= 3 else "DEMO-INDIA"


def space_db_path(space_id: str, base_dir: Path | None = None) -> Path:
    """Return isolated SQLite path for a given workspace space_id."""
    safe = sanitize_space_id(space_id)
    if base_dir is not None:
        return base_dir / f"{safe}.db"
    if os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
        return Path("/tmp/spaces") / f"{safe}.db"
    return Path(__file__).resolve().parent.parent / "data" / "spaces" / f"{safe}.db"


def utc_now_iso(offset_minutes: float = 0.0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(minutes=offset_minutes)
    return dt.replace(microsecond=0).isoformat()


def today_str(offset_days: int = 0) -> str:
    return (datetime.now() + timedelta(days=offset_days)).strftime("%Y-%m-%d")


class Database:
    """Thread-safe SQLite store for RakshaCareLink with optional Upstash/Vercel KV cloud snapshot sync."""

    def __init__(self, db_path: str | Path | None = None, space_id: str = "DEMO-INDIA") -> None:
        self.space_id = sanitize_space_id(space_id)
        self.db_path = Path(db_path or os.environ.get("RAKSHA_CARELINK_DB_PATH", DEFAULT_DB_PATH))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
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
        self.init_schema()
        self.seed_if_empty()

    def _kv_key(self) -> str:
        return f"raksha_space_v3:{self.space_id}"

    def cloud_pull(self) -> bool:
        """Restore SQLite file from Upstash Redis / Vercel KV REST if configured."""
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
                    raw_bytes = base64.b64decode(b64)
                    tmp_path = self.db_path.with_suffix(".db.tmp")
                    tmp_path.write_bytes(raw_bytes)
                    tmp_path.replace(self.db_path)
                    return True
        except (urllib.error.URLError, ValueError, TimeoutError, OSError):
            return False
        return False

    def cloud_push(self) -> bool:
        """Persist current SQLite file snapshot to Upstash Redis / Vercel KV REST if configured."""
        if not self._kv_url or not self._kv_token or not self.db_path.exists():
            return False
        b64 = base64.b64encode(self.db_path.read_bytes()).decode("ascii")
        payload = json.dumps(["SET", self._kv_key(), b64]).encode("utf-8")
        req = urllib.request.Request(
            self._kv_url,
            data=payload,
            headers={
                "Authorization": f"Bearer {self._kv_token}",
                "Content-Type": "application/json",
            },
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
        conn.execute("PRAGMA foreign_keys = ON;")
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

    def _ensure_column(self, conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
        cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS citizen_profile (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    full_name TEXT NOT NULL,
                    age INTEGER NOT NULL,
                    gender TEXT NOT NULL,
                    blood_group TEXT NOT NULL,
                    abha_id TEXT NOT NULL,
                    pmjay_eligible INTEGER NOT NULL DEFAULT 1,
                    village_or_city TEXT NOT NULL,
                    allergies_json TEXT NOT NULL,
                    chronic_conditions_json TEXT NOT NULL,
                    trusted_contacts_json TEXT NOT NULL,
                    emergency_note TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scam_scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT NOT NULL UNIQUE,
                    input_type TEXT NOT NULL,
                    content TEXT NOT NULL,
                    extracted_url TEXT NOT NULL DEFAULT '',
                    screenshot_preview TEXT NOT NULL DEFAULT '',
                    verdict TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    indicators_json TEXT NOT NULL,
                    plain_explanation TEXT NOT NULL,
                    hindi_explanation TEXT NOT NULL,
                    report_1930_summary TEXT NOT NULL,
                    case_status TEXT NOT NULL DEFAULT 'Classified',
                    reported_1930 INTEGER NOT NULL DEFAULT 0,
                    cyber_ack_number TEXT NOT NULL DEFAULT '',
                    upi_utr TEXT NOT NULL DEFAULT '',
                    evidence_hash TEXT NOT NULL DEFAULT '',
                    safe_hold_locked INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sos_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sos_ref TEXT NOT NULL DEFAULT '',
                    trigger_source TEXT NOT NULL,
                    latitude REAL,
                    longitude REAL,
                    location_label TEXT NOT NULL,
                    sms_payload TEXT NOT NULL,
                    verification_hash TEXT NOT NULL DEFAULT '',
                    silent_mode INTEGER NOT NULL DEFAULT 0,
                    duress_triggered INTEGER NOT NULL DEFAULT 0,
                    redact_medical INTEGER NOT NULL DEFAULT 0,
                    resolution_mode TEXT NOT NULL DEFAULT '',
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS threat_blocklist (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    indicator_type TEXT NOT NULL,
                    indicator_value TEXT NOT NULL,
                    normalized_value TEXT NOT NULL UNIQUE,
                    reason TEXT NOT NULL DEFAULT '',
                    added_by TEXT NOT NULL DEFAULT 'Citizen',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sos_security (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    pin_lock_enabled INTEGER NOT NULL DEFAULT 0,
                    salt TEXT NOT NULL DEFAULT '',
                    safe_pin_hash TEXT NOT NULL DEFAULT '',
                    duress_pin_hash TEXT NOT NULL DEFAULT '',
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT NOT NULL DEFAULT '',
                    silent_default INTEGER NOT NULL DEFAULT 0,
                    redact_medical_sms INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS safety_checkins (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    label TEXT NOT NULL,
                    duration_seconds INTEGER NOT NULL,
                    expires_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ARMED',
                    sos_event_id INTEGER,
                    created_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS hospital_beds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hospital_name TEXT NOT NULL UNIQUE,
                    hfr_id TEXT NOT NULL,
                    distance_km REAL NOT NULL,
                    icu_avail INTEGER NOT NULL,
                    oxygen_avail INTEGER NOT NULL,
                    trauma_avail INTEGER NOT NULL,
                    maternity_avail INTEGER NOT NULL,
                    general_avail INTEGER NOT NULL,
                    emoc_ready INTEGER NOT NULL DEFAULT 1,
                    ot_ready INTEGER NOT NULL DEFAULT 1,
                    blood_stock_json TEXT NOT NULL,
                    specialist_phone TEXT NOT NULL DEFAULT '+91-522-220-9108',
                    ambulance_unit TEXT NOT NULL,
                    eta_minutes INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS bed_reservations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    referral_code TEXT NOT NULL,
                    hospital_name TEXT NOT NULL,
                    bed_type TEXT NOT NULL,
                    ambulance_unit TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS referrals (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    referral_code TEXT NOT NULL UNIQUE,
                    patient_name TEXT NOT NULL,
                    patient_age INTEGER NOT NULL,
                    patient_gender TEXT NOT NULL,
                    abha_id TEXT NOT NULL DEFAULT '',
                    hfr_from TEXT NOT NULL DEFAULT 'HFR-PHC-UP-0142',
                    hpr_doctor TEXT NOT NULL DEFAULT 'HPR-DR-88120',
                    pmjay_verified INTEGER NOT NULL DEFAULT 1,
                    blood_group TEXT NOT NULL,
                    allergies TEXT NOT NULL,
                    from_clinic TEXT NOT NULL,
                    to_hospital TEXT NOT NULL,
                    target_specialty TEXT NOT NULL,
                    is_maternal INTEGER NOT NULL DEFAULT 0,
                    urgency TEXT NOT NULL,
                    mews_score INTEGER NOT NULL DEFAULT 0,
                    maternal_alerts_json TEXT NOT NULL DEFAULT '[]',
                    sbar_situation TEXT NOT NULL,
                    sbar_background TEXT NOT NULL,
                    sbar_assessment TEXT NOT NULL,
                    sbar_recommendation TEXT NOT NULL,
                    vitals_json TEXT NOT NULL,
                    given_treatments_json TEXT NOT NULL,
                    sms_token TEXT NOT NULL,
                    ambulance_unit TEXT NOT NULL DEFAULT '',
                    bed_reserved TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    nack_reason TEXT NOT NULL DEFAULT '',
                    er_notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS recovery_plans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    patient_name TEXT NOT NULL,
                    discharge_hospital TEXT NOT NULL,
                    diagnosis TEXT NOT NULL,
                    follow_up_date TEXT NOT NULL,
                    red_flags_json TEXT NOT NULL,
                    medications_json TEXT NOT NULL,
                    confirmed INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS recovery_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    plan_id INTEGER NOT NULL,
                    med_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    logged_by TEXT NOT NULL,
                    tier_level INTEGER NOT NULL,
                    logged_at TEXT NOT NULL,
                    FOREIGN KEY (plan_id) REFERENCES recovery_plans(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS recovery_vitals (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recorded_at TEXT NOT NULL,
                    systolic INTEGER NOT NULL,
                    diastolic INTEGER NOT NULL,
                    spo2 INTEGER NOT NULL,
                    sugar INTEGER NOT NULL,
                    weight_kg REAL NOT NULL,
                    escalation_zone TEXT NOT NULL,
                    symptom_note TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS caregiver_members (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    tier_level INTEGER NOT NULL,
                    phone TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS telemetry_pings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_role TEXT NOT NULL,
                    battery_pct INTEGER NOT NULL DEFAULT 85,
                    network_type TEXT NOT NULL DEFAULT '4G',
                    latitude REAL,
                    longitude REAL,
                    location_label TEXT NOT NULL DEFAULT '',
                    awake_status TEXT NOT NULL DEFAULT 'Awake & Active',
                    pinged_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS confidential_documents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    doc_ref TEXT NOT NULL UNIQUE,
                    category TEXT NOT NULL,
                    has_attachment INTEGER NOT NULL DEFAULT 0,
                    enc_payload TEXT NOT NULL,
                    integrity_sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            # Safe schema migrations for existing SQLite files / Upstash snapshots
            self._ensure_column(conn, "scam_scans", "evidence_hash", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "scam_scans", "safe_hold_locked", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "sos_events", "sos_ref", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "sos_events", "verification_hash", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "sos_events", "silent_mode", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "sos_events", "duress_triggered", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "sos_events", "redact_medical", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "sos_events", "resolution_mode", "TEXT NOT NULL DEFAULT ''")
            conn.execute(
                """
                INSERT OR IGNORE INTO sos_security (
                    id, pin_lock_enabled, salt, safe_pin_hash, duress_pin_hash,
                    failed_attempts, locked_until, silent_default, redact_medical_sms, updated_at
                ) VALUES (1, 0, '', '', '', 0, '', 0, 0, ?)
                """,
                (utc_now_iso(),),
            )

    def seed_if_empty(self) -> None:
        seeded = False
        with self.connect() as conn:
            row = conn.execute("SELECT id FROM citizen_profile WHERE id = 1").fetchone()
            if row is None:
                self._insert_seed_data(conn)
                seeded = True
        if seeded and self._kv_url and self._kv_token:
            self.cloud_push()

    def reset_demo_data(self) -> None:
        with self.connect(sync_cloud=True) as conn:
            for table in (
                "confidential_documents",
                "safety_checkins",
                "sos_security",
                "threat_blocklist",
                "telemetry_pings",
                "audit_logs",
                "recovery_vitals",
                "recovery_logs",
                "recovery_plans",
                "caregiver_members",
                "bed_reservations",
                "referrals",
                "hospital_beds",
                "sos_events",
                "scam_scans",
                "citizen_profile",
            ):
                conn.execute(f"DELETE FROM {table}")
            self._insert_seed_data(conn)

    def initialize_private_user_profile(self, profile_data: dict[str, Any]) -> None:
        """Isolate a private user's personal database by replacing demo PII/records with their own clean profile."""
        now = utc_now_iso()
        full_name = str(profile_data.get("full_name", "Private User")).strip() or "Private User"
        age = max(1, min(120, int(profile_data.get("age") or 35)))
        gender = str(profile_data.get("gender", "Other")).strip() or "Other"
        blood_group = str(profile_data.get("blood_group", "O+")).strip() or "O+"
        abha_id = str(profile_data.get("abha_id", "")).strip() or "Pending ABHA Link"
        loc = str(profile_data.get("village_or_city", "India")).strip() or "India"
        allergies = profile_data.get("allergies") or ["None reported"]
        if isinstance(allergies, str):
            allergies = [a.strip() for a in allergies.split(",") if a.strip()] or ["None reported"]
        conditions = profile_data.get("chronic_conditions") or ["None reported"]
        if isinstance(conditions, str):
            conditions = [c.strip() for c in conditions.split(",") if c.strip()] or ["None reported"]
        contact_name = str(profile_data.get("caregiver_name", "Trusted Contact")).strip() or "Trusted Contact"
        contact_phone = str(profile_data.get("caregiver_phone", "")).strip() or "Not set"
        contacts = [{"name": contact_name, "relation": "Primary Trusted Contact", "phone": contact_phone}]
        note = str(profile_data.get("emergency_note", f"Private encrypted health workspace for {full_name}.")).strip()

        with self.connect(sync_cloud=True) as conn:
            for table in (
                "confidential_documents",
                "safety_checkins",
                "threat_blocklist",
                "telemetry_pings",
                "audit_logs",
                "recovery_vitals",
                "recovery_logs",
                "recovery_plans",
                "caregiver_members",
                "bed_reservations",
                "referrals",
                "sos_events",
                "scam_scans",
            ):
                conn.execute(f"DELETE FROM {table}")

            conn.execute(
                """
                UPDATE citizen_profile
                SET full_name = ?, age = ?, gender = ?, blood_group = ?, abha_id = ?,
                    village_or_city = ?, allergies_json = ?, chronic_conditions_json = ?,
                    trusted_contacts_json = ?, emergency_note = ?, updated_at = ?
                WHERE id = 1
                """,
                (
                    full_name,
                    age,
                    gender,
                    blood_group,
                    abha_id,
                    loc,
                    json.dumps(allergies),
                    json.dumps(conditions),
                    json.dumps(contacts),
                    note,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO caregiver_members (name, relation, tier_level, phone, created_at)
                VALUES (?, ?, 3, ?, ?)
                """,
                (contact_name, "Primary Care Manager", contact_phone, now),
            )
            self._append_audit_conn(conn, "PROFILE_ISOLATION", "INIT_PRIVATE_PROFILE", self.space_id, "owner", "OK")

    def _append_audit_conn(
        self,
        conn: sqlite3.Connection,
        actor: str,
        action: str,
        target: str,
        client_ip: str,
        outcome: str,
    ) -> None:
        ts = utc_now_iso()
        last = conn.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = last["entry_hash"] if last else "GENESIS_00000000"
        eh = compute_audit_hash(prev_hash, ts, actor, action, target, client_ip, outcome)
        conn.execute(
            """
            INSERT INTO audit_logs (timestamp, actor, action, target, client_ip, outcome, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, actor, action, target, client_ip, outcome, prev_hash, eh),
        )

    def log_audit(self, actor: str, action: str, target: str, client_ip: str, outcome: str) -> None:
        with self.connect(sync_cloud=True) as conn:
            self._append_audit_conn(conn, actor, action, target, client_ip, outcome)

    def verify_audit_chain(self) -> dict[str, Any]:
        with self.connect() as conn:
            rows = [dict(r) for r in conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()]
        prev = "GENESIS_00000000"
        for row in rows:
            expected = compute_audit_hash(
                prev,
                row["timestamp"],
                row["actor"],
                row["action"],
                row["target"],
                row["client_ip"],
                row["outcome"],
            )
            if row["prev_hash"] != prev or row["entry_hash"] != expected:
                return {"valid": False, "checked_entries": len(rows), "broken_id": row["id"]}
            prev = row["entry_hash"]
        return {"valid": True, "checked_entries": len(rows), "head_hash": prev}

    def _insert_seed_data(self, conn: sqlite3.Connection) -> None:
        now = utc_now_iso()
        contacts = [
            {"name": "Ananya Verma", "relation": "Daughter (Primary)", "phone": "+91-98765-43210"},
            {"name": "Dr. Suresh Patel", "relation": "PHC Medical Officer", "phone": "+91-94220-11223"},
        ]
        conn.execute(
            """
            INSERT INTO citizen_profile (
                id, full_name, age, gender, blood_group, abha_id, pmjay_eligible, village_or_city,
                allergies_json, chronic_conditions_json, trusted_contacts_json, emergency_note, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                1,
                "Kamla Devi",
                68,
                "Female",
                "B+",
                "91-4821-7730-1194",
                1,
                "Rampur PHC Block, Barabanki",
                json.dumps(["Penicillin (Severe Anaphylaxis Risk)", "Sulfa Drugs"]),
                json.dumps(["Hypertension", "Type 2 Diabetes", "Mild Angina"]),
                json.dumps(contacts),
                "Carries rural PHC referral card; speaks Hindi. PM-JAY Cashless eligible.",
                now,
            ),
        )

        conn.executemany(
            """
            INSERT INTO scam_scans (
                case_id, input_type, content, extracted_url, screenshot_preview, verdict,
                risk_score, indicators_json, plain_explanation, hindi_explanation,
                report_1930_summary, case_status, reported_1930, cyber_ack_number, upi_utr,
                evidence_hash, safe_hold_locked, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "RKS-4091",
                    "WhatsApp Link",
                    "PM-JAY Ayushman Health Card KYC pending! Update within 2 hours at http://abha-kyc-verify.xyz/claim or cover will cancel.",
                    "http://abha-kyc-verify.xyz/claim",
                    "",
                    "Scam",
                    94,
                    json.dumps(["Fake Government/ABHA Impersonation", "High-Risk Domain (.xyz)", "2-Hour Panic Deadline"]),
                    "SCAM DETECTED: Official ABHA or Ayushman Bharat portals NEVER send .xyz links threatening cancellation in 2 hours.",
                    "सावधान (धोखाधड़ी): सरकारी आयुष्मान या बैंक पोर्टल कभी भी ऐसे नकली .xyz लिंक भेजकर 2 घंटे में कार्ड बंद करने की धमकी नहीं देते।",
                    "Case RKS-4091 | Fake ABHA/PM-JAY KYC Link (http://abha-kyc-verify.xyz/claim). Report to 1930 / Chakshu immediately.",
                    "Safe-Hold Locked",
                    0,
                    "",
                    "",
                    compute_evidence_seal(
                        "RKS-4091",
                        utc_now_iso(-180),
                        "WhatsApp Link",
                        "http://abha-kyc-verify.xyz/claim",
                        94,
                        "PM-JAY Ayushman Health Card KYC pending!",
                    ),
                    1,
                    utc_now_iso(-180),
                ),
                (
                    "RKS-4088",
                    "SMS",
                    "District Hospital OPD reminder: Follow-up Cardiology desk opens 9:30 AM tomorrow. Carry Referral ID RCL-2041.",
                    "",
                    "",
                    "Likely Safe",
                    6,
                    json.dumps(["No OTP/PIN demand", "No suspicious payment link"]),
                    "LIKELY SAFE: Standard appointment reminder with no link or payment coercion.",
                    "सुरक्षित दिखता है: यह सामान्य अस्पताल अपॉइंटमेंट रिमाइंडर है।",
                    "No 1930 report required.",
                    "Closed Safe",
                    0,
                    "",
                    "",
                    compute_evidence_seal("RKS-4088", utc_now_iso(-420), "SMS", "", 6, "District Hospital OPD reminder"),
                    0,
                    utc_now_iso(-420),
                ),
            ],
        )

        conn.execute(
            """
            INSERT OR REPLACE INTO sos_security (
                id, pin_lock_enabled, salt, safe_pin_hash, duress_pin_hash,
                failed_attempts, locked_until, silent_default, redact_medical_sms, updated_at
            ) VALUES (1, 0, '', '', '', 0, '', 0, 0, ?)
            """,
            (now,),
        )

        conn.execute(
            """
            INSERT OR IGNORE INTO threat_blocklist (
                indicator_type, indicator_value, normalized_value, reason, added_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "Domain / URL",
                "abha-kyc-verify.xyz",
                "abha-kyc-verify.xyz",
                "Known fake Ayushman ABHA phishing domain (Case RKS-4091)",
                "Raksha Shield Seed",
                now,
            ),
        )

        hospitals = [
            (
                "District Civil Hospital ER",
                "HFR-UP-DH-0041",
                28.4,
                3,
                7,
                4,
                5,
                18,
                1,
                1,
                json.dumps({"O+": 8, "O-": 2, "B+": 11, "A+": 6, "AB+": 3}),
                "+91-5248-220-108",
                "108-AMB-UP41-09",
                24,
                now,
            ),
            (
                "KGMU Trauma & Cardiology Center",
                "HFR-UP-TER-0102",
                52.0,
                5,
                14,
                9,
                6,
                32,
                1,
                1,
                json.dumps({"O+": 16, "O-": 5, "B+": 21, "A+": 14, "AB+": 7}),
                "+91-522-225-8800",
                "108-AMB-UP32-14",
                46,
                now,
            ),
            (
                "CHC Fatehpur Stabilization Unit",
                "HFR-UP-CHC-0018",
                11.2,
                0,
                4,
                2,
                3,
                12,
                0,
                0,
                json.dumps({"O+": 1, "O-": 0, "B+": 2, "A+": 1, "AB+": 0}),
                "+91-5248-241-108",
                "108-AMB-UP41-03",
                14,
                now,
            ),
        ]
        conn.executemany(
            """
            INSERT INTO hospital_beds (
                hospital_name, hfr_id, distance_km, icu_avail, oxygen_avail,
                trauma_avail, maternity_avail, general_avail, emoc_ready, ot_ready,
                blood_stock_json, specialist_phone, ambulance_unit, eta_minutes, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            hospitals,
        )

        conn.executemany(
            """
            INSERT INTO referrals (
                referral_code, patient_name, patient_age, patient_gender, abha_id,
                hfr_from, hpr_doctor, pmjay_verified, blood_group, allergies,
                from_clinic, to_hospital, target_specialty, is_maternal, urgency, mews_score, maternal_alerts_json,
                sbar_situation, sbar_background, sbar_assessment, sbar_recommendation,
                vitals_json, given_treatments_json, sms_token, ambulance_unit, bed_reserved,
                status, nack_reason, er_notes, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "RCL-2041",
                    "Kamla Devi",
                    68,
                    "Female",
                    "91-4821-7730-1194",
                    "HFR-PHC-UP-0142",
                    "HPR-DR-88120",
                    1,
                    "B+",
                    "Penicillin, Sulfa Drugs",
                    "PHC Rampur (Rural Clinic)",
                    "District Civil Hospital ER",
                    "Cardiology / Emergency",
                    0,
                    "CRITICAL",
                    5,
                    "[]",
                    "68F presenting with sudden substernal chest heaviness and diaphoresis for 45 mins.",
                    "Known hypertension & Type 2 diabetes. Penicillin allergy. Stabilized at PHC with 300mg Aspirin + 0.5mg Sorbitrate SL.",
                    "BP 178/102 mmHg, SpO2 91%, MEWS 5 (High Acuity). Suspected acute coronary syndrome.",
                    "Immediate ER ECG, Troponin-I & Cardiology triage. DO NOT repeat loading Aspirin 300mg.",
                    json.dumps({"bp": "178/102", "pulse": 106, "spo2": 91, "temp": "98.4 F", "glucose": "188 mg/dL"}),
                    json.dumps(["Aspirin 300mg PO (20:15)", "Sorbitrate 0.5mg SL (20:20)", "O2 4L/min mask"]),
                    "RCL-2041|CRIT|MEWS5|Kamla68F|B+|ALLERGY:Penicillin,Sulfa|BP178/102|SPO2:91|GIVEN:Aspirin300mg,Sorbitrate|TO:Cardiology",
                    "108-AMB-UP41-09",
                    "ICU Bed #4 Reserved (30m Lock)",
                    "In Transit",
                    "",
                    "",
                    utc_now_iso(-110),
                    utc_now_iso(-110),
                ),
                (
                    "RCL-1988",
                    "Maheshwar Prasad",
                    54,
                    "Male",
                    "91-3190-5521-4402",
                    "HFR-CHC-UP-0091",
                    "HPR-DR-71904",
                    1,
                    "O+",
                    "None reported",
                    "CHC Fatehpur",
                    "KGMU Trauma & Cardiology Center",
                    "Orthopedics",
                    0,
                    "PRIORITY",
                    2,
                    "[]",
                    "54M with closed right tibial shaft fracture following two-wheeler fall.",
                    "No chronic illness. Tetanus toxoid IM + IV Paracetamol 1g given at CHC; limb splinted.",
                    "Vitals stable (BP 130/82, SpO2 98%, MEWS 2). Distal pulses intact; requires ortho fixation.",
                    "Priority Ortho X-ray & surgical review; avoid duplicate IV Paracetamol within 6 hours.",
                    json.dumps({"bp": "130/82", "pulse": 88, "spo2": 98, "temp": "98.6 F", "glucose": "112 mg/dL"}),
                    json.dumps(["Inj Tetanus Toxoid 0.5mL IM", "IV Paracetamol 1g (14:00)", "Slab Splint"]),
                    "RCL-1988|PRIO|MEWS2|Maheshwar54M|O+|BP130/82|SPO2:98|GIVEN:TT,IV-PCM1g|TO:Ortho",
                    "108-AMB-UP32-14",
                    "Trauma Bed #2 Released",
                    "Discharged Home",
                    "",
                    "ORIF completed cleanly. Discharged with oral recovery plan.",
                    utc_now_iso(-2880),
                    utc_now_iso(-1440),
                ),
            ],
        )

        conn.execute(
            """
            INSERT INTO bed_reservations (referral_code, hospital_name, bed_type, ambulance_unit, expires_at, status, created_at)
            VALUES (?, ?, ?, ?, ?, 'LOCKED', ?)
            """,
            ("RCL-2041", "District Civil Hospital ER", "ICU / CCU Bed", "108-AMB-UP41-09", utc_now_iso(30), now),
        )

        cur = conn.execute(
            """
            INSERT INTO recovery_plans (
                patient_name, discharge_hospital, diagnosis, follow_up_date,
                red_flags_json, medications_json, confirmed, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "Kamla Devi",
                "District Civil Hospital ER",
                "Hypertensive Urgency & Unstable Angina (Post-Stabilization)",
                today_str(5),
                json.dumps([
                    "Chest pain lasting > 10 minutes",
                    "Sudden breathlessness or fainting",
                    "Black stools or unusual bleeding",
                ]),
                json.dumps([
                    {"name": "Clopidogrel 75mg", "slot": "Morning", "instruction": "1 tablet after breakfast", "reconcile": "NEWLY ADDED"},
                    {"name": "Atorvastatin 20mg", "slot": "Night", "instruction": "1 tablet after dinner", "reconcile": "DOSE CHANGED (10mg → 20mg)"},
                    {"name": "Metformin 500mg", "slot": "Morning & Night", "instruction": "After meals", "reconcile": "CONTINUED"},
                    {"name": "Ibuprofen 400mg", "slot": "STOPPED", "instruction": "Do NOT take with blood thinner", "reconcile": "DISCONTINUED"},
                ]),
                1,
                utc_now_iso(-600),
            ),
        )
        plan_id = int(cur.lastrowid)

        conn.executemany(
            """
            INSERT INTO recovery_logs (plan_id, med_name, status, reason, logged_by, tier_level, logged_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (plan_id, "Clopidogrel 75mg", "taken", "", "Ananya Verma", 3, utc_now_iso(-480)),
                (plan_id, "Metformin 500mg", "taken", "", "Ramesh Yadav", 2, utc_now_iso(-470)),
                (plan_id, "Atorvastatin 20mg", "taken", "", "Ananya Verma", 3, utc_now_iso(-120)),
            ],
        )

        conn.executemany(
            """
            INSERT INTO recovery_vitals (recorded_at, systolic, diastolic, spo2, sugar, weight_kg, escalation_zone, symptom_note)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (today_str(-3), 148, 92, 95, 142, 62.4, "YELLOW", "Mild fatigue after discharge"),
                (today_str(-2), 138, 86, 96, 131, 62.2, "GREEN", "Slept comfortably"),
                (today_str(-1), 132, 82, 97, 124, 62.0, "GREEN", "Short walk at home without chest discomfort"),
            ],
        )

        conn.executemany(
            """
            INSERT INTO caregiver_members (name, relation, tier_level, phone, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            [
                ("Ananya Verma", "Daughter (Primary Care Manager)", 3, "+91-98765-43210", now),
                ("Ramesh Yadav", "Local Helper / Neighbor", 2, "+91-97111-55443", now),
                ("Vikram Verma", "Son (Remote Relative)", 1, "+91-98220-77665", now),
            ],
        )

        self._append_audit_conn(conn, "SYSTEM_INIT", "SEED_PLATFORM", f"space:{self.space_id}", "127.0.0.1", "OK")
        self._append_audit_conn(conn, "DR_SURESH_PATEL", "CREATE_REFERRAL", "RCL-2041", "10.24.8.12", "OK")

        conn.executemany(
            """
            INSERT INTO telemetry_pings (
                device_role, battery_pct, network_type, latitude, longitude,
                location_label, awake_status, pinged_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("Senior Phone (Kamla Devi)", 78, "4G", 26.9242, 81.1943, "Rampur PHC Block, Barabanki", "Awake & Safe", utc_now_iso(-2)),
                ("108 Ambulance (UP41-09)", 92, "4G", 26.9310, 81.2150, "En Route -> District Civil Hospital ER", "In Transit (ETA 24m)", utc_now_iso(-1)),
            ],
        )

    def get_bundle(self) -> dict[str, Any]:
        if self._kv_url and self._kv_token:
            self.cloud_pull()
        expired_triggered = False
        with self.connect() as conn:
            if self._evaluate_expired_checkins_conn(conn):
                expired_triggered = True
            profile_row = dict(conn.execute("SELECT * FROM citizen_profile WHERE id = 1").fetchone())
            profile_row["allergies"] = json.loads(profile_row.pop("allergies_json"))
            profile_row["chronic_conditions"] = json.loads(profile_row.pop("chronic_conditions_json"))
            profile_row["trusted_contacts"] = json.loads(profile_row.pop("trusted_contacts_json"))

            scam_scans = []
            for r in conn.execute("SELECT * FROM scam_scans ORDER BY id DESC LIMIT 20").fetchall():
                item = dict(r)
                item["indicators"] = json.loads(item.pop("indicators_json"))
                scam_scans.append(item)

            sos_events = [dict(r) for r in conn.execute("SELECT * FROM sos_events ORDER BY id DESC LIMIT 10").fetchall()]
            threat_blocklist = [dict(r) for r in conn.execute("SELECT * FROM threat_blocklist ORDER BY id DESC LIMIT 50").fetchall()]
            sos_security = self._public_sos_security_conn(conn)
            safety_checkins = [dict(r) for r in conn.execute("SELECT * FROM safety_checkins ORDER BY id DESC LIMIT 10").fetchall()]

            hospital_beds = []
            for r in conn.execute("SELECT * FROM hospital_beds ORDER BY distance_km ASC").fetchall():
                h = dict(r)
                h["blood_stock"] = json.loads(h.pop("blood_stock_json"))
                hospital_beds.append(h)

            bed_reservations = [dict(r) for r in conn.execute("SELECT * FROM bed_reservations ORDER BY id DESC LIMIT 15").fetchall()]

            referrals = []
            for r in conn.execute("SELECT * FROM referrals ORDER BY id DESC LIMIT 25").fetchall():
                ref = dict(r)
                ref["vitals"] = json.loads(ref.pop("vitals_json"))
                ref["given_treatments"] = json.loads(ref.pop("given_treatments_json"))
                ref["maternal_alerts"] = json.loads(ref.pop("maternal_alerts_json"))
                referrals.append(ref)

            plans = []
            for r in conn.execute("SELECT * FROM recovery_plans ORDER BY id DESC LIMIT 10").fetchall():
                pl = dict(r)
                pl["red_flags"] = json.loads(pl.pop("red_flags_json"))
                pl["medications"] = json.loads(pl.pop("medications_json"))
                plans.append(pl)

            logs = [dict(r) for r in conn.execute("SELECT * FROM recovery_logs ORDER BY id DESC LIMIT 30").fetchall()]
            vitals_history = [dict(r) for r in conn.execute("SELECT * FROM recovery_vitals ORDER BY recorded_at ASC, id ASC LIMIT 20").fetchall()]
            caregivers = [dict(r) for r in conn.execute("SELECT * FROM caregiver_members ORDER BY tier_level DESC, id ASC").fetchall()]
            audit_logs = [dict(r) for r in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 30").fetchall()]
            telemetry = [dict(r) for r in conn.execute("SELECT * FROM telemetry_pings ORDER BY id DESC LIMIT 12").fetchall()]

        if expired_triggered and self._kv_url and self._kv_token:
            self.cloud_push()

        return {
            "workspace_id": self.space_id,
            "cloud_kv_configured": bool(self._kv_url and self._kv_token),
            "profile": profile_row,
            "scam_scans": scam_scans,
            "sos_events": sos_events,
            "threat_blocklist": threat_blocklist,
            "sos_security": sos_security,
            "safety_checkins": safety_checkins,
            "hospital_beds": hospital_beds,
            "bed_reservations": bed_reservations,
            "referrals": referrals,
            "recovery_plans": plans,
            "recovery_logs": logs,
            "recovery_vitals": vitals_history,
            "caregivers": caregivers,
            "audit_logs": audit_logs,
            "telemetry_pings": telemetry,
        }

    def record_telemetry(
        self,
        device_role: str,
        battery_pct: int,
        network_type: str,
        lat: float | None,
        lon: float | None,
        location_label: str,
        awake_status: str,
    ) -> int:
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            cur = conn.execute(
                """
                INSERT INTO telemetry_pings (
                    device_role, battery_pct, network_type, latitude, longitude,
                    location_label, awake_status, pinged_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    device_role.strip() or "Mobile Device",
                    max(1, min(100, int(battery_pct))),
                    network_type.strip() or "4G",
                    float(lat) if lat is not None else None,
                    float(lon) if lon is not None else None,
                    location_label.strip(),
                    awake_status.strip() or "Active",
                    now,
                ),
            )
            return int(cur.lastrowid)

    def save_scam_scan(self, scan: dict[str, Any]) -> tuple[int, str]:
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            case_id = f"RKS-{secrets.randbelow(9000) + 1000}"
            while conn.execute("SELECT id FROM scam_scans WHERE case_id = ?", (case_id,)).fetchone():
                case_id = f"RKS-{secrets.randbelow(9000) + 1000}"
            safe_hold = 1 if scan["verdict"] == "Scam" else 0
            case_status = "Safe-Hold Locked" if scan["verdict"] == "Scam" else ("Pending Verify" if scan["verdict"] == "Verify" else "Closed Safe")
            evidence_hash = compute_evidence_seal(
                case_id,
                now,
                scan["input_type"],
                scan["extracted_url"],
                int(scan["risk_score"]),
                scan["content"],
            )
            summary = scan["report_1930_summary"].replace("1930 / Chakshu Incident Draft", f"Case {case_id} | 1930 / Chakshu Draft")
            if "Seal:" not in summary:
                summary += f" | Seal: {evidence_hash[:16]}"
            scan["evidence_hash"] = evidence_hash
            scan["safe_hold_locked"] = safe_hold
            scan["case_status"] = case_status
            scan["report_1930_summary"] = summary
            cur = conn.execute(
                """
                INSERT INTO scam_scans (
                    case_id, input_type, content, extracted_url, screenshot_preview, verdict,
                    risk_score, indicators_json, plain_explanation, hindi_explanation,
                    report_1930_summary, case_status, reported_1930, cyber_ack_number, upi_utr,
                    evidence_hash, safe_hold_locked, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', '', ?, ?, ?)
                """,
                (
                    case_id,
                    scan["input_type"],
                    scan["content"],
                    scan["extracted_url"],
                    scan.get("screenshot_preview", ""),
                    scan["verdict"],
                    int(scan["risk_score"]),
                    json.dumps(scan["indicators"]),
                    scan["plain_explanation"],
                    scan["hindi_explanation"],
                    summary,
                    case_status,
                    evidence_hash,
                    safe_hold,
                    now,
                ),
            )
            return int(cur.lastrowid), case_id

    def mark_scam_reported(self, scan_id: int, ack_number: str = "", utr: str = "") -> bool:
        with self.connect(sync_cloud=True) as conn:
            cur = conn.execute(
                """
                UPDATE scam_scans
                SET reported_1930 = 1, case_status = '1930 Filed',
                    cyber_ack_number = COALESCE(NULLIF(?, ''), cyber_ack_number),
                    upi_utr = COALESCE(NULLIF(?, ''), upi_utr)
                WHERE id = ?
                """,
                (ack_number.strip(), utr.strip(), scan_id),
            )
            return cur.rowcount > 0

    def release_scam_safe_hold(self, scan_id: int, pin: str = "", client_ip: str = "127.0.0.1") -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            row = conn.execute("SELECT * FROM scam_scans WHERE id = ?", (scan_id,)).fetchone()
            if row is None:
                return {"ok": False, "status": 404, "error": "Scam scan record not found"}
            pin_res = self._verify_pin_conn(conn, pin, client_ip, "RELEASE_SCAM_SAFE_HOLD")
            if not pin_res["allowed"]:
                return {"ok": False, "status": 429 if pin_res.get("locked") else 403, "error": pin_res["error"]}
            if pin_res["mode"] == "DURESS_PIN":
                sos_id = self._insert_duress_sos_conn(
                    conn,
                    f"Coerced Scam Safe-Hold Override ({row['case_id']})",
                    client_ip,
                )
                return {
                    "ok": True,
                    "released": True,
                    "masked_safe": True,
                    "duress_silent": True,
                    "sos_id": sos_id,
                }
            conn.execute(
                "UPDATE scam_scans SET safe_hold_locked = 0, case_status = 'Guardian Reviewed' WHERE id = ?",
                (scan_id,),
            )
            self._append_audit_conn(conn, "GUARDIAN_PIN", "RELEASE_SCAM_SAFE_HOLD", row["case_id"], client_ip, "RELEASED")
            return {"ok": True, "released": True, "masked_safe": False, "duress_silent": False, "timestamp": now}

    def get_blocklist(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM threat_blocklist ORDER BY id DESC LIMIT 100").fetchall()]

    def add_blocklist_item(
        self,
        indicator_type: str,
        indicator_value: str,
        reason: str = "",
        added_by: str = "Citizen",
    ) -> dict[str, Any]:
        clean_val = str(indicator_value or "").strip()
        norm_val = normalize_threat_indicator(clean_val)
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            existing = conn.execute("SELECT * FROM threat_blocklist WHERE normalized_value = ?", (norm_val,)).fetchone()
            if existing:
                return dict(existing)
            cur = conn.execute(
                """
                INSERT INTO threat_blocklist (indicator_type, indicator_value, normalized_value, reason, added_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (indicator_type.strip() or "Threat Indicator", clean_val, norm_val, reason.strip() or "User quarantined threat", added_by.strip() or "Citizen", now),
            )
            row = conn.execute("SELECT * FROM threat_blocklist WHERE id = ?", (int(cur.lastrowid),)).fetchone()
            return dict(row)

    def remove_blocklist_item(self, item_id: int, pin: str = "", client_ip: str = "127.0.0.1") -> dict[str, Any]:
        with self.connect(sync_cloud=True) as conn:
            pin_res = self._verify_pin_conn(conn, pin, client_ip, "REMOVE_BLOCKLIST_ITEM")
            if not pin_res["allowed"]:
                return {"ok": False, "status": 429 if pin_res.get("locked") else 403, "error": pin_res["error"]}
            cur = conn.execute("DELETE FROM threat_blocklist WHERE id = ?", (item_id,))
            if cur.rowcount == 0:
                return {"ok": False, "status": 404, "error": "Blocklist entry not found"}
            return {"ok": True, "removed": True}

    def _public_sos_security_conn(self, conn: sqlite3.Connection) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM sos_security WHERE id = 1").fetchone()
        if row is None:
            return {
                "pin_lock_enabled": False,
                "has_safe_pin": False,
                "has_duress_pin": False,
                "failed_attempts": 0,
                "locked_until": "",
                "is_locked": False,
                "silent_default": False,
                "redact_medical_sms": False,
            }
        locked_until = str(row["locked_until"] or "")
        is_locked = False
        if locked_until:
            try:
                is_locked = datetime.fromisoformat(locked_until) > datetime.now(timezone.utc)
            except ValueError:
                is_locked = False
        return {
            "pin_lock_enabled": bool(row["pin_lock_enabled"]),
            "has_safe_pin": bool(row["safe_pin_hash"]),
            "has_duress_pin": bool(row["duress_pin_hash"]),
            "failed_attempts": int(row["failed_attempts"] or 0),
            "locked_until": locked_until,
            "is_locked": is_locked,
            "silent_default": bool(row["silent_default"]),
            "redact_medical_sms": bool(row["redact_medical_sms"]),
        }

    def get_sos_security_public(self) -> dict[str, Any]:
        with self.connect() as conn:
            return self._public_sos_security_conn(conn)

    def _verify_pin_conn(
        self,
        conn: sqlite3.Connection,
        pin: str,
        client_ip: str = "127.0.0.1",
        action_ctx: str = "SOS_PIN_CHECK",
    ) -> dict[str, Any]:
        row = conn.execute("SELECT * FROM sos_security WHERE id = 1").fetchone()
        if row is None or not row["pin_lock_enabled"] or not row["safe_pin_hash"]:
            return {"allowed": True, "mode": "NO_PIN_REQUIRED"}

        now_dt = datetime.now(timezone.utc)
        locked_until = str(row["locked_until"] or "")
        if locked_until:
            try:
                if datetime.fromisoformat(locked_until) > now_dt:
                    return {
                        "allowed": False,
                        "locked": True,
                        "error": "PIN verification temporarily locked due to repeated failures. Wait 60 seconds.",
                    }
            except ValueError:
                pass

        clean_pin = str(pin or "").strip()
        if not clean_pin:
            return {"allowed": False, "locked": False, "error": "Family Safe-PIN is required for this security action."}

        if verify_pin(clean_pin, row["salt"], row["safe_pin_hash"]):
            conn.execute("UPDATE sos_security SET failed_attempts = 0, locked_until = '' WHERE id = 1")
            return {"allowed": True, "mode": "SAFE_PIN"}

        d_hash = str(row["duress_pin_hash"] or "")
        if ":" in d_hash:
            d_salt, d_digest = d_hash.split(":", 1)
            if verify_pin(clean_pin, d_salt, d_digest):
                conn.execute("UPDATE sos_security SET failed_attempts = 0, locked_until = '' WHERE id = 1")
                return {"allowed": True, "mode": "DURESS_PIN"}

        fails = int(row["failed_attempts"] or 0) + 1
        new_lock = utc_now_iso(1) if fails >= 5 else ""
        conn.execute(
            "UPDATE sos_security SET failed_attempts = ?, locked_until = ? WHERE id = 1",
            (fails, new_lock),
        )
        self._append_audit_conn(
            conn,
            "SOS_PIN_GUARD",
            f"{action_ctx}_FAIL",
            f"attempt_{fails}",
            client_ip,
            "LOCKED_60S" if fails >= 5 else "403_PIN_MISMATCH",
        )
        return {
            "allowed": False,
            "locked": fails >= 5,
            "failed_attempts": fails,
            "error": "Incorrect Safe-PIN. Cooldown lockout activated for 60s." if fails >= 5 else f"Incorrect Safe-PIN ({fails}/5 attempts).",
        }

    def update_sos_security(self, data: dict[str, Any], client_ip: str = "127.0.0.1") -> tuple[bool, str, int, dict[str, Any]]:
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            row = conn.execute("SELECT * FROM sos_security WHERE id = 1").fetchone()
            if row["pin_lock_enabled"] and row["safe_pin_hash"]:
                check = self._verify_pin_conn(conn, str(data.get("current_pin", "")), client_ip, "UPDATE_SOS_POLICY")
                if not check["allowed"]:
                    return False, check["error"], 429 if check.get("locked") else 403, self._public_sos_security_conn(conn)
                if check["mode"] == "DURESS_PIN":
                    return False, "Current Safe-PIN is incorrect.", 403, self._public_sos_security_conn(conn)

            salt = str(row["salt"] or "")
            safe_hash = str(row["safe_pin_hash"] or "")
            duress_stored = str(row["duress_pin_hash"] or "")

            new_safe = str(data.get("safe_pin", "")).strip()
            new_duress = str(data.get("duress_pin", "")).strip()
            clear_duress = bool(data.get("clear_duress", False))

            if new_safe:
                ok, res_pin = validate_pin_format(new_safe)
                if not ok:
                    return False, res_pin, 400, self._public_sos_security_conn(conn)
                new_safe = res_pin

            if new_duress:
                ok, res_dpin = validate_pin_format(new_duress)
                if not ok:
                    return False, f"Duress {res_dpin}", 400, self._public_sos_security_conn(conn)
                new_duress = res_dpin

            if new_safe and new_duress and new_safe == new_duress:
                return False, "Duress PIN must be different from Safe-PIN.", 400, self._public_sos_security_conn(conn)
            if new_safe and not new_duress and ":" in duress_stored:
                d_salt, d_digest = duress_stored.split(":", 1)
                if verify_pin(new_safe, d_salt, d_digest):
                    return False, "Safe-PIN cannot match the existing Duress PIN.", 400, self._public_sos_security_conn(conn)
            if new_duress and not new_safe and safe_hash and verify_pin(new_duress, salt, safe_hash):
                return False, "Duress PIN must be different from Safe-PIN.", 400, self._public_sos_security_conn(conn)

            if new_safe:
                salt, safe_hash = hash_pin(new_safe)
            if clear_duress:
                duress_stored = ""
            elif new_duress:
                d_salt, d_digest = hash_pin(new_duress)
                duress_stored = f"{d_salt}:{d_digest}"

            pin_lock_enabled = bool(data.get("pin_lock_enabled", bool(row["pin_lock_enabled"])))
            if pin_lock_enabled and not safe_hash:
                return False, "Set a 4-8 digit Safe-PIN before enabling PIN Lock.", 400, self._public_sos_security_conn(conn)

            silent_default = bool(data.get("silent_default", bool(row["silent_default"])))
            redact_medical_sms = bool(data.get("redact_medical_sms", bool(row["redact_medical_sms"])))

            conn.execute(
                """
                UPDATE sos_security
                SET pin_lock_enabled = ?, salt = ?, safe_pin_hash = ?, duress_pin_hash = ?,
                    failed_attempts = 0, locked_until = '', silent_default = ?, redact_medical_sms = ?, updated_at = ?
                WHERE id = 1
                """,
                (
                    1 if pin_lock_enabled else 0,
                    salt,
                    safe_hash,
                    duress_stored,
                    1 if silent_default else 0,
                    1 if redact_medical_sms else 0,
                    now,
                ),
            )
            self._append_audit_conn(
                conn,
                "SOS_VAULT",
                "UPDATE_SOS_SECURITY_POLICY",
                f"pin_lock={pin_lock_enabled},duress={bool(duress_stored)}",
                client_ip,
                "OK",
            )
            return True, "SOS Security Policy updated.", 200, self._public_sos_security_conn(conn)

    def _insert_duress_sos_conn(
        self,
        conn: sqlite3.Connection,
        source: str,
        client_ip: str = "127.0.0.1",
        lat: float | None = None,
        lon: float | None = None,
    ) -> int:
        now = utc_now_iso()
        prof = dict(conn.execute("SELECT * FROM citizen_profile WHERE id = 1").fetchone())
        prof["allergies"] = json.loads(prof.pop("allergies_json"))
        sec = conn.execute("SELECT redact_medical_sms FROM sos_security WHERE id = 1").fetchone()
        redact = bool(sec and sec["redact_medical_sms"])
        sos_ref = f"SOS-{secrets.token_hex(2).upper()}"
        sms_payload = build_sos_sms_payload(
            prof,
            f"DURESS COERCION ALERT @ {prof['village_or_city']}",
            lat,
            lon,
            redact_medical=redact,
            sos_ref=sos_ref,
        )
        vhash = compute_sos_verification(sos_ref, now, sms_payload)
        cur = conn.execute(
            """
            INSERT INTO sos_events (
                sos_ref, trigger_source, latitude, longitude, location_label, sms_payload,
                verification_hash, silent_mode, duress_triggered, redact_medical, active, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?, 1, ?)
            """,
            (sos_ref, source, lat, lon, prof["village_or_city"], sms_payload, vhash, 1 if redact else 0, now),
        )
        self._append_audit_conn(conn, "DURESS_GUARD", "SILENT_COERCION_SOS", sos_ref, client_ip, "DURESS_ACTIVE")
        return int(cur.lastrowid)

    def trigger_duress_countdown_cancel(
        self,
        pin: str,
        lat: float | None = None,
        lon: float | None = None,
        client_ip: str = "127.0.0.1",
    ) -> dict[str, Any]:
        with self.connect(sync_cloud=True) as conn:
            check = self._verify_pin_conn(conn, pin, client_ip, "SOS_COUNTDOWN_CANCEL")
            if not check["allowed"]:
                return {"ok": False, "status": 429 if check.get("locked") else 403, "error": check["error"]}
            if check["mode"] == "DURESS_PIN":
                sos_id = self._insert_duress_sos_conn(conn, "Silent Duress Cancel Trap", client_ip, lat, lon)
                return {"ok": True, "cancelled": True, "masked_safe": True, "duress_silent": True, "sos_id": sos_id}
            self._append_audit_conn(conn, "CITIZEN_SOS", "CANCEL_SOS_COUNTDOWN", "countdown", client_ip, "CANCELLED_PIN_OK")
            return {"ok": True, "cancelled": True, "masked_safe": False, "duress_silent": False}

    def create_sos(
        self,
        trigger_source: str,
        lat: float | None,
        lon: float | None,
        location_label: str,
        sms_payload: str,
        silent_mode: bool = False,
        duress_triggered: bool = False,
        redact_medical: bool = False,
        sos_ref: str = "",
    ) -> int:
        now = utc_now_iso()
        ref = sos_ref or f"SOS-{secrets.token_hex(2).upper()}"
        vhash = compute_sos_verification(ref, now, sms_payload)
        with self.connect(sync_cloud=True) as conn:
            cur = conn.execute(
                """
                INSERT INTO sos_events (
                    sos_ref, trigger_source, latitude, longitude, location_label, sms_payload,
                    verification_hash, silent_mode, duress_triggered, redact_medical, active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    ref,
                    trigger_source,
                    lat,
                    lon,
                    location_label,
                    sms_payload,
                    vhash,
                    1 if silent_mode else 0,
                    1 if duress_triggered else 0,
                    1 if redact_medical else 0,
                    now,
                ),
            )
            return int(cur.lastrowid)

    def resolve_sos(self, sos_id: int, pin: str = "", client_ip: str = "127.0.0.1") -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            row = conn.execute("SELECT * FROM sos_events WHERE id = ?", (sos_id,)).fetchone()
            if row is None:
                return {"ok": False, "status": 404, "error": "SOS event not found"}
            check = self._verify_pin_conn(conn, pin, client_ip, "SOS_RESOLVE")
            if not check["allowed"]:
                return {"ok": False, "status": 429 if check.get("locked") else 403, "error": check["error"]}
            if check["mode"] == "DURESS_PIN":
                conn.execute(
                    "UPDATE sos_events SET duress_triggered = 1, silent_mode = 1, active = 1 WHERE id = ?",
                    (sos_id,),
                )
                self._append_audit_conn(
                    conn,
                    "DURESS_GUARD",
                    "SOS_DURESS_COERCION_SILENT",
                    row["sos_ref"] or f"sos_{sos_id}",
                    client_ip,
                    "DURESS_ACTIVE",
                )
                return {"ok": True, "resolved": True, "masked_safe": True, "duress_silent": True}

            conn.execute(
                "UPDATE sos_events SET active = 0, resolved_at = ?, resolution_mode = ? WHERE id = ?",
                (now, check["mode"], sos_id),
            )
            return {"ok": True, "resolved": True, "masked_safe": False, "duress_silent": False}

    def create_safety_checkin(self, label: str, duration_seconds: int, client_ip: str = "127.0.0.1") -> dict[str, Any]:
        dur = max(5, min(86400, int(duration_seconds)))
        now = utc_now_iso()
        expires = utc_now_iso(dur / 60.0)
        clean_label = str(label or "Safety Check-In Watch").strip()[:100] or "Safety Check-In Watch"
        with self.connect(sync_cloud=True) as conn:
            conn.execute("UPDATE safety_checkins SET status = 'REPLACED', completed_at = ? WHERE status = 'ARMED'", (now,))
            cur = conn.execute(
                """
                INSERT INTO safety_checkins (label, duration_seconds, expires_at, status, created_at)
                VALUES (?, ?, ?, 'ARMED', ?)
                """,
                (clean_label, dur, expires, now),
            )
            self._append_audit_conn(conn, "CITIZEN_WATCH", "ARM_DEADMAN_TIMER", f"{clean_label} ({dur}s)", client_ip, "ARMED")
            row = conn.execute("SELECT * FROM safety_checkins WHERE id = ?", (int(cur.lastrowid),)).fetchone()
            return dict(row)

    def confirm_safety_checkin(self, checkin_id: int, pin: str = "", client_ip: str = "127.0.0.1") -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            row = conn.execute("SELECT * FROM safety_checkins WHERE id = ?", (checkin_id,)).fetchone()
            if row is None:
                return {"ok": False, "status": 404, "error": "Check-in timer not found"}
            check = self._verify_pin_conn(conn, pin, client_ip, "DEADMAN_CHECKIN_CONFIRM")
            if not check["allowed"]:
                return {"ok": False, "status": 429 if check.get("locked") else 403, "error": check["error"]}
            if check["mode"] == "DURESS_PIN":
                sos_id = self._insert_duress_sos_conn(conn, f"Duress Check-In ({row['label']})", client_ip)
                conn.execute(
                    "UPDATE safety_checkins SET status = 'COMPLETED', completed_at = ? WHERE id = ?",
                    (now, checkin_id),
                )
                return {"ok": True, "confirmed": True, "masked_safe": True, "duress_silent": True, "sos_id": sos_id}
            conn.execute(
                "UPDATE safety_checkins SET status = 'COMPLETED', completed_at = ? WHERE id = ?",
                (now, checkin_id),
            )
            self._append_audit_conn(conn, "CITIZEN_WATCH", "CONFIRM_DEADMAN_SAFE", row["label"], client_ip, "SAFE")
            return {"ok": True, "confirmed": True, "masked_safe": False, "duress_silent": False}

    def _evaluate_expired_checkins_conn(self, conn: sqlite3.Connection, client_ip: str = "WATCHDOG") -> list[int]:
        now_dt = datetime.now(timezone.utc)
        now_iso = utc_now_iso()
        armed_rows = conn.execute("SELECT * FROM safety_checkins WHERE status = 'ARMED'").fetchall()
        triggered_ids: list[int] = []
        if not armed_rows:
            return triggered_ids
        prof = dict(conn.execute("SELECT * FROM citizen_profile WHERE id = 1").fetchone())
        prof["allergies"] = json.loads(prof.pop("allergies_json"))
        sec = conn.execute("SELECT redact_medical_sms FROM sos_security WHERE id = 1").fetchone()
        redact = bool(sec and sec["redact_medical_sms"])

        for row in armed_rows:
            try:
                exp_dt = datetime.fromisoformat(row["expires_at"])
            except ValueError:
                continue
            if exp_dt <= now_dt:
                sos_ref = f"SOS-{secrets.token_hex(2).upper()}"
                sms_payload = build_sos_sms_payload(
                    prof,
                    f"MISSED CHECK-IN: {row['label']} @ {prof['village_or_city']}",
                    None,
                    None,
                    redact_medical=redact,
                    sos_ref=sos_ref,
                )
                vhash = compute_sos_verification(sos_ref, now_iso, sms_payload)
                cur = conn.execute(
                    """
                    INSERT INTO sos_events (
                        sos_ref, trigger_source, latitude, longitude, location_label, sms_payload,
                        verification_hash, silent_mode, duress_triggered, redact_medical, active, created_at
                    ) VALUES (?, ?, NULL, NULL, ?, ?, ?, 0, 0, ?, 1, ?)
                    """,
                    (
                        sos_ref,
                        f"Dead-Man Safety Timer Expired ({row['label']})",
                        prof["village_or_city"],
                        sms_payload,
                        vhash,
                        1 if redact else 0,
                        now_iso,
                    ),
                )
                sos_id = int(cur.lastrowid)
                conn.execute(
                    "UPDATE safety_checkins SET status = 'TRIGGERED_SOS', sos_event_id = ?, completed_at = ? WHERE id = ?",
                    (sos_id, now_iso, row["id"]),
                )
                self._append_audit_conn(conn, "DEADMAN_WATCHDOG", "DEADMAN_TIMER_EXPIRED_SOS", sos_ref, client_ip, "ACTIVE")
                triggered_ids.append(sos_id)
        return triggered_ids

    def evaluate_expired_checkins(self, client_ip: str = "WATCHDOG") -> list[int]:
        with self.connect(sync_cloud=True) as conn:
            return self._evaluate_expired_checkins_conn(conn, client_ip)

    def reserve_bed_and_ambulance(self, referral_code: str, hospital_name: str, bed_type: str) -> dict[str, Any] | None:
        now = utc_now_iso()
        expires = utc_now_iso(30)
        col_map = {
            "ICU / CCU Bed": "icu_avail",
            "Oxygen / HDU Bed": "oxygen_avail",
            "Trauma / Ortho Bed": "trauma_avail",
            "Maternity / NICU Bed": "maternity_avail",
            "General Bed": "general_avail",
        }
        col = col_map.get(bed_type, "icu_avail")
        with self.connect(sync_cloud=True) as conn:
            hosp = conn.execute("SELECT * FROM hospital_beds WHERE hospital_name = ?", (hospital_name,)).fetchone()
            if hosp is None or int(hosp[col]) <= 0:
                return None
            conn.execute(f"UPDATE hospital_beds SET {col} = {col} - 1, updated_at = ? WHERE id = ?", (now, hosp["id"]))
            conn.execute(
                """
                INSERT INTO bed_reservations (referral_code, hospital_name, bed_type, ambulance_unit, expires_at, status, created_at)
                VALUES (?, ?, ?, ?, ?, 'LOCKED', ?)
                """,
                (referral_code, hospital_name, bed_type, hosp["ambulance_unit"], expires, now),
            )
            conn.execute(
                "UPDATE referrals SET ambulance_unit = ?, bed_reserved = ?, updated_at = ? WHERE UPPER(referral_code) = UPPER(?)",
                (hosp["ambulance_unit"], f"{bed_type} (30m Lock)", now, referral_code),
            )
            return {
                "hospital_name": hospital_name,
                "bed_type": bed_type,
                "ambulance_unit": hosp["ambulance_unit"],
                "eta_minutes": hosp["eta_minutes"],
                "expires_at": expires,
            }

    def create_referral(self, ref: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            code = f"RCL-{secrets.randbelow(9000) + 1000}"
            while conn.execute("SELECT id FROM referrals WHERE referral_code = ?", (code,)).fetchone():
                code = f"RCL-{secrets.randbelow(9000) + 1000}"
            sms_token = ref["sms_token_template"].replace("{CODE}", code)
            cur = conn.execute(
                """
                INSERT INTO referrals (
                    referral_code, patient_name, patient_age, patient_gender, abha_id,
                    hfr_from, hpr_doctor, pmjay_verified, blood_group, allergies,
                    from_clinic, to_hospital, target_specialty, is_maternal, urgency, mews_score, maternal_alerts_json,
                    sbar_situation, sbar_background, sbar_assessment, sbar_recommendation,
                    vitals_json, given_treatments_json, sms_token, ambulance_unit, bed_reserved,
                    status, nack_reason, er_notes, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Referred', '', '', ?, ?)
                """,
                (
                    code,
                    ref["patient_name"],
                    int(ref["patient_age"]),
                    ref["patient_gender"],
                    ref.get("abha_id", ""),
                    ref.get("hfr_from", "HFR-PHC-UP-0142"),
                    ref.get("hpr_doctor", "HPR-DR-88120"),
                    1 if ref.get("pmjay_verified", True) else 0,
                    ref["blood_group"],
                    ref["allergies"],
                    ref["from_clinic"],
                    ref["to_hospital"],
                    ref["target_specialty"],
                    1 if ref.get("is_maternal") else 0,
                    ref["urgency"],
                    int(ref.get("mews_score", 0)),
                    json.dumps(ref.get("maternal_alerts", [])),
                    ref["sbar_situation"],
                    ref["sbar_background"],
                    ref["sbar_assessment"],
                    ref["sbar_recommendation"],
                    json.dumps(ref["vitals"]),
                    json.dumps(ref["given_treatments"]),
                    sms_token,
                    ref.get("ambulance_unit", ""),
                    ref.get("bed_reserved", ""),
                    now,
                    now,
                ),
            )
            return {
                "id": int(cur.lastrowid),
                "referral_code": code,
                "sms_token": sms_token,
                "mews_score": int(ref.get("mews_score", 0)),
                "maternal_alerts": ref.get("maternal_alerts", []),
                "status": "Referred",
            }

    def get_referral_by_code(self, code: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM referrals WHERE UPPER(referral_code) = UPPER(?)",
                (code.strip(),),
            ).fetchone()
            if row is None:
                return None
            item = dict(row)
            item["vitals"] = json.loads(item.pop("vitals_json"))
            item["given_treatments"] = json.loads(item.pop("given_treatments_json"))
            item["maternal_alerts"] = json.loads(item.pop("maternal_alerts_json"))
            return item

    def update_referral_status(self, code: str, status: str, er_notes: str = "", nack_reason: str = "") -> bool:
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            row = conn.execute(
                "SELECT er_notes, nack_reason FROM referrals WHERE UPPER(referral_code) = UPPER(?)",
                (code.strip(),),
            ).fetchone()
            if row is None:
                return False
            merged_note = er_notes.strip() if er_notes.strip() else row["er_notes"]
            merged_nack = nack_reason.strip() if nack_reason.strip() else row["nack_reason"]
            conn.execute(
                "UPDATE referrals SET status = ?, er_notes = ?, nack_reason = ?, updated_at = ? WHERE UPPER(referral_code) = UPPER(?)",
                (status, merged_note, merged_nack, now, code.strip()),
            )
            return True

    def create_recovery_plan(self, plan: dict[str, Any]) -> int:
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            cur = conn.execute(
                """
                INSERT INTO recovery_plans (
                    patient_name, discharge_hospital, diagnosis, follow_up_date,
                    red_flags_json, medications_json, confirmed, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    plan["patient_name"],
                    plan["discharge_hospital"],
                    plan["diagnosis"],
                    plan.get("follow_up_date", today_str(7)),
                    json.dumps(plan["red_flags"]),
                    json.dumps(plan["medications"]),
                    now,
                ),
            )
            return int(cur.lastrowid)

    def log_recovery_dose(self, plan_id: int, med_name: str, status: str, logged_by: str, tier_level: int, reason: str = "") -> int:
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            cur = conn.execute(
                """
                INSERT INTO recovery_logs (plan_id, med_name, status, reason, logged_by, tier_level, logged_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (plan_id, med_name, status, reason.strip(), logged_by, int(tier_level), now),
            )
            return int(cur.lastrowid)

    def add_recovery_vital(self, v: dict[str, Any]) -> int:
        with self.connect(sync_cloud=True) as conn:
            cur = conn.execute(
                """
                INSERT INTO recovery_vitals (recorded_at, systolic, diastolic, spo2, sugar, weight_kg, escalation_zone, symptom_note)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    v.get("recorded_at", today_str()),
                    int(v["systolic"]),
                    int(v["diastolic"]),
                    int(v["spo2"]),
                    int(v["sugar"]),
                    float(v.get("weight_kg", 62.0)),
                    v["escalation_zone"],
                    v.get("symptom_note", "").strip(),
                ),
            )
            return int(cur.lastrowid)

    def update_caregiver_tier(self, member_id: int, tier_level: int) -> bool:
        with self.connect(sync_cloud=True) as conn:
            cur = conn.execute(
                "UPDATE caregiver_members SET tier_level = ? WHERE id = ?",
                (max(1, min(3, int(tier_level))), member_id),
            )
            return cur.rowcount > 0

    def update_profile(self, data: dict[str, Any]) -> None:
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            row = dict(conn.execute("SELECT * FROM citizen_profile WHERE id = 1").fetchone())
            conn.execute(
                """
                UPDATE citizen_profile
                SET full_name = ?, age = ?, gender = ?, blood_group = ?, abha_id = ?,
                    village_or_city = ?, allergies_json = ?, chronic_conditions_json = ?,
                    trusted_contacts_json = ?, emergency_note = ?, updated_at = ?
                WHERE id = 1
                """,
                (
                    data.get("full_name", row["full_name"]),
                    int(data.get("age", row["age"])),
                    data.get("gender", row["gender"]),
                    data.get("blood_group", row["blood_group"]),
                    data.get("abha_id", row["abha_id"]),
                    data.get("village_or_city", row["village_or_city"]),
                    json.dumps(data.get("allergies", json.loads(row["allergies_json"]))),
                    json.dumps(data.get("chronic_conditions", json.loads(row["chronic_conditions_json"]))),
                    json.dumps(data.get("trusted_contacts", json.loads(row["trusted_contacts_json"]))),
                    data.get("emergency_note", row["emergency_note"]),
                    now,
                ),
            )

    def count_confidential_documents(self) -> int:
        with self.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM confidential_documents").fetchone()
            return int(row["cnt"] if row else 0)

    def add_confidential_document(self, cipher: VaultCipher, data: dict[str, Any]) -> dict[str, Any]:
        allowed_cats = {
            "Medical Report",
            "Discharge Paper",
            "Receipt",
            "Prescription",
            "Personal Confidential",
        }
        category = str(data.get("category", "Medical Report")).strip()
        if category not in allowed_cats:
            category = "Personal Confidential"
        title = str(data.get("title", "")).strip()[:120]
        if not title:
            raise ValueError("Document title is required")
        issuer = str(data.get("issuer", "")).strip()[:120]
        doc_date = str(data.get("doc_date", today_str())).strip()[:32]
        notes = str(data.get("notes", "")).strip()[:4000]
        file_name = str(data.get("file_name", "")).strip()[:120]
        file_mime = str(data.get("file_mime", "")).strip()[:64]
        file_data_url = str(data.get("file_data_url", "")).strip()
        has_att = 1 if file_data_url else 0

        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            doc_ref = f"DOC-{secrets.token_hex(3).upper()}"
            while conn.execute("SELECT id FROM confidential_documents WHERE doc_ref = ?", (doc_ref,)).fetchone():
                doc_ref = f"DOC-{secrets.token_hex(3).upper()}"
            secret_blob = json.dumps(
                {
                    "title": title,
                    "issuer": issuer,
                    "doc_date": doc_date,
                    "notes": notes,
                    "file_name": file_name,
                    "file_mime": file_mime,
                    "file_data_url": file_data_url,
                },
                ensure_ascii=False,
            )
            integrity = hashlib.sha256(f"{doc_ref}|{category}|{secret_blob}".encode("utf-8")).hexdigest()
            enc_payload = cipher.encrypt_text(secret_blob, context=f"doc:{self.space_id}")
            cur = conn.execute(
                """
                INSERT INTO confidential_documents (
                    doc_ref, category, has_attachment, enc_payload, integrity_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (doc_ref, category, has_att, enc_payload, integrity, now),
            )
            return {
                "id": int(cur.lastrowid),
                "doc_ref": doc_ref,
                "category": category,
                "title": title,
                "issuer": issuer,
                "doc_date": doc_date,
                "has_attachment": bool(has_att),
                "file_name": file_name,
                "file_mime": file_mime,
                "integrity_sha256": integrity[:16],
                "created_at": now,
            }

    def list_confidential_documents(self, cipher: VaultCipher) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM confidential_documents ORDER BY id DESC").fetchall()
        items: list[dict[str, Any]] = []
        for r in rows:
            plain = cipher.decrypt_text(str(r["enc_payload"]), context=f"doc:{self.space_id}")
            if not plain:
                continue
            try:
                meta = json.loads(plain)
            except ValueError:
                continue
            items.append(
                {
                    "id": int(r["id"]),
                    "doc_ref": str(r["doc_ref"]),
                    "category": str(r["category"]),
                    "title": str(meta.get("title", "")),
                    "issuer": str(meta.get("issuer", "")),
                    "doc_date": str(meta.get("doc_date", "")),
                    "notes": str(meta.get("notes", "")),
                    "has_attachment": bool(int(r["has_attachment"] or 0)),
                    "file_name": str(meta.get("file_name", "")),
                    "file_mime": str(meta.get("file_mime", "")),
                    "integrity_sha256": str(r["integrity_sha256"])[:16],
                    "created_at": str(r["created_at"]),
                }
            )
        return items

    def get_confidential_document(self, cipher: VaultCipher, doc_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            r = conn.execute("SELECT * FROM confidential_documents WHERE id = ?", (int(doc_id),)).fetchone()
        if r is None:
            return None
        plain = cipher.decrypt_text(str(r["enc_payload"]), context=f"doc:{self.space_id}")
        if not plain:
            return None
        meta = json.loads(plain)
        expected = hashlib.sha256(f"{r['doc_ref']}|{r['category']}|{plain}".encode("utf-8")).hexdigest()
        return {
            "id": int(r["id"]),
            "doc_ref": str(r["doc_ref"]),
            "category": str(r["category"]),
            "title": str(meta.get("title", "")),
            "issuer": str(meta.get("issuer", "")),
            "doc_date": str(meta.get("doc_date", "")),
            "notes": str(meta.get("notes", "")),
            "has_attachment": bool(int(r["has_attachment"] or 0)),
            "file_name": str(meta.get("file_name", "")),
            "file_mime": str(meta.get("file_mime", "")),
            "file_data_url": str(meta.get("file_data_url", "")),
            "integrity_verified": expected == str(r["integrity_sha256"]),
            "created_at": str(r["created_at"]),
        }

    def delete_confidential_document(self, doc_id: int) -> bool:
        with self.connect(sync_cloud=True) as conn:
            cur = conn.execute("DELETE FROM confidential_documents WHERE id = ?", (int(doc_id),))
            return cur.rowcount > 0


_SPACE_DB_CACHE: dict[tuple[str, str], Database] = {}


def get_database_for_space(space_id: str | None, default_db: Database) -> Database:
    """Return cached Database for a workspace code, storing per-space DBs alongside default_db."""
    safe = sanitize_space_id(space_id)
    if safe == "DEMO-INDIA" or safe == default_db.space_id:
        return default_db
    spaces_dir = default_db.db_path.parent / "spaces"
    cache_key = (str(spaces_dir), safe)
    cached = _SPACE_DB_CACHE.get(cache_key)
    if cached is not None:
        return cached
    db = Database(db_path=space_db_path(safe, base_dir=spaces_dir), space_id=safe)
    _SPACE_DB_CACHE[cache_key] = db
    return db
