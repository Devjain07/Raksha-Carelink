"""SQLite persistence layer with blood bank stock, maternal referrals, ACK/NACK accountability, caller/APK checks, recovery reconciliation & vitals."""

from __future__ import annotations

import base64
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

from .security import compute_audit_hash

DEFAULT_DB_PATH = (
    Path("/tmp/raksha_carelink.db")
    if (os.environ.get("VERCEL") or os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))
    else Path(__file__).resolve().parent.parent / "data" / "raksha_carelink.db"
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
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sos_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    trigger_source TEXT NOT NULL,
                    latitude REAL,
                    longitude REAL,
                    location_label TEXT NOT NULL,
                    sms_payload TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT NOT NULL DEFAULT ''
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
                """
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
                report_1930_summary, case_status, reported_1930, cyber_ack_number, upi_utr, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    "Safe-Hold Alerted",
                    0,
                    "",
                    "",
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
                    utc_now_iso(-420),
                ),
            ],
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
        with self.connect() as conn:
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

        return {
            "workspace_id": self.space_id,
            "cloud_kv_configured": bool(self._kv_url and self._kv_token),
            "profile": profile_row,
            "scam_scans": scam_scans,
            "sos_events": sos_events,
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
            case_status = "Safe-Hold Alerted" if scan["verdict"] == "Scam" else ("Pending Verify" if scan["verdict"] == "Verify" else "Closed Safe")
            cur = conn.execute(
                """
                INSERT INTO scam_scans (
                    case_id, input_type, content, extracted_url, screenshot_preview, verdict,
                    risk_score, indicators_json, plain_explanation, hindi_explanation,
                    report_1930_summary, case_status, reported_1930, cyber_ack_number, upi_utr, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', '', ?)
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
                    scan["report_1930_summary"].replace("1930 / Chakshu Incident Draft", f"Case {case_id} | 1930 / Chakshu Draft"),
                    case_status,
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

    def create_sos(self, trigger_source: str, lat: float | None, lon: float | None, location_label: str, sms_payload: str) -> int:
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            cur = conn.execute(
                """
                INSERT INTO sos_events (trigger_source, latitude, longitude, location_label, sms_payload, active, created_at)
                VALUES (?, ?, ?, ?, ?, 1, ?)
                """,
                (trigger_source, lat, lon, location_label, sms_payload, now),
            )
            return int(cur.lastrowid)

    def resolve_sos(self, sos_id: int) -> bool:
        now = utc_now_iso()
        with self.connect(sync_cloud=True) as conn:
            cur = conn.execute("UPDATE sos_events SET active = 0, resolved_at = ? WHERE id = ?", (now, sos_id))
            return cur.rowcount > 0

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
