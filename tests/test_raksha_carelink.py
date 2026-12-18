"""Comprehensive security (WAF, CSRF, Rate Limit, Audit Chain), clinical, and API tests for RakshaCareLink."""

from __future__ import annotations

import http.cookiejar
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from raksha_carelink.db import Database, sanitize_space_id
from raksha_carelink.engines import (
    build_fhir_r4_bundle,
    build_referral_payload,
    classify_scam_input,
    compute_mews_score,
    decode_sms_token,
    evaluate_maternal_trauma,
    evaluate_recovery_vital,
    inspect_caller_or_apk,
    parse_discharge_summary,
    recommend_hospital,
)
from raksha_carelink.server import PUBLIC_DIR, create_server


class RakshaCareLinkEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.tmp.name) / "test_rcl.db")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_three_tier_scam_and_caller_apk_guard(self) -> None:
        scam = classify_scam_input(
            "Phone Call",
            "Digital arrest warrant! Install AnyDesk and send OTP immediately.",
            url_hint="http://xn--sbi-kyc.xyz/pay",
        )
        self.assertEqual(scam["verdict"], "Scam")
        self.assertGreaterEqual(scam["risk_score"], 55)
        self.assertTrue(any("Punycode" in i or "Homograph" in i for i in scam["indicators"]))
        self.assertIn("1930", scam["report_1930_summary"])

        apk_res = inspect_caller_or_apk("RTO_eChallan_KYC.apk")
        self.assertEqual(apk_res["verdict"], "Scam")
        self.assertGreaterEqual(apk_res["risk_score"], 75)

        foreign_call = inspect_caller_or_apk("+92-300-1122334")
        self.assertEqual(foreign_call["verdict"], "Scam")

        trai_ok = inspect_caller_or_apk("AD-SBIINB-S")
        self.assertEqual(trai_ok["verdict"], "Likely Safe")

        verify = classify_scam_input("SMS", "Urgent warning: verify your account within 2 hours.")
        self.assertEqual(verify["verdict"], "Verify")

        safe = classify_scam_input("SMS", "District Hospital OPD reminder tomorrow at 10 AM.")
        self.assertEqual(safe["verdict"], "Likely Safe")

    def test_maternal_triage_routing_mews_sms_and_fhir_bundle(self) -> None:
        self.assertGreaterEqual(compute_mews_score("182/104", 118, 89), 6)
        mat_alerts = evaluate_maternal_trauma("154/98", 114, 93, "Bleeding and fall trauma")
        self.assertGreaterEqual(len(mat_alerts), 3)

        bundle = self.db.get_bundle()
        ranked = recommend_hospital(bundle["hospital_beds"], specialty="Obstetrics", blood_group="O-", is_maternal=True)
        self.assertTrue(ranked[0]["ready"])
        self.assertFalse(ranked[-1]["ready"])  # CHC Fatehpur has 0 O- and emoc_ready=0

        payload = build_referral_payload(
            {
                "patient_name": "Meera Devi",
                "patient_age": 27,
                "blood_group": "O-",
                "abha_id": "91-1122-3344-5566",
                "from_clinic": "PHC Rampur",
                "to_hospital": "District Civil Hospital ER",
                "target_specialty": "Obstetrics",
                "is_maternal": True,
                "allergies": "Penicillin",
                "bp": "154/98",
                "pulse": "116",
                "spo2": "92",
                "given_treatments": ["MgSO4 4g IV", "O2 4L/min"],
                "sbar_situation": "Pregnant trauma with bleeding",
            }
        )
        self.assertEqual(payload["urgency"], "CRITICAL")
        self.assertTrue(payload["is_maternal"])

        created = self.db.create_referral(payload)
        decoded = decode_sms_token(created["sms_token"])
        self.assertEqual(decoded["referral_code"], created["referral_code"])
        self.assertTrue(decoded["is_maternal"])
        self.assertTrue(any("MgSO4" in m for m in decoded["given_treatments"]))

        ref = self.db.get_referral_by_code(created["referral_code"])
        assert ref is not None
        fhir = build_fhir_r4_bundle(ref)
        self.assertEqual(fhir["resourceType"], "Bundle")
        rtypes = {e["resource"]["resourceType"] for e in fhir["entry"]}
        self.assertTrue({"Patient", "ServiceRequest", "Observation", "MedicationAdministration"}.issubset(rtypes))

    def test_discharge_reconciliation_and_vitals_escalation(self) -> None:
        draft = parse_discharge_summary(
            "Hospital: Civil Hospital\nDiagnosis: Stable Angina\nNEW: Tab Clopidogrel 75mg OD morning\nSTOP: Tab Ibuprofen 400mg\nRed Flag: Return if chest pain > 10m",
            "Kamla Devi",
        )
        self.assertEqual(draft["discharge_hospital"], "Civil Hospital")
        self.assertEqual(draft["medications"][0]["reconcile"], "NEWLY ADDED")
        self.assertEqual(draft["medications"][1]["reconcile"], "DISCONTINUED")
        self.assertEqual(evaluate_recovery_vital(180, 108, 89, 140, "chest pain"), "RED")
        self.assertEqual(evaluate_recovery_vital(128, 82, 97, 120, ""), "GREEN")


class RakshaCareLinkSecurityAndApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.server = create_server(
            host="127.0.0.1",
            port=0,
            db_path=Path(self.tmp.name) / "api_rcl.db",
            public_dir=PUBLIC_DIR,
            general_rate_limit=120,
            sensitive_rate_limit=25,
        )
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.csrf_token = ""

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def _fetch_csrf(self) -> str:
        status, body, _ = self._req("/api/security/csrf")
        self.assertEqual(status, 200)
        self.csrf_token = json.loads(body.decode("utf-8"))["csrf_token"]
        return self.csrf_token

    def _req(
        self,
        path: str,
        method: str = "GET",
        payload: dict | None = None,
        csrf_override: str | None = None,
    ) -> tuple[int, bytes, dict[str, str]]:
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers: dict[str, str] = {}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if method in ("POST", "PATCH"):
            if csrf_override is not None:
                if csrf_override:
                    headers["X-CSRF-Token"] = csrf_override
            else:
                if not self.csrf_token:
                    self._fetch_csrf()
                headers["X-CSRF-Token"] = self.csrf_token

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=5) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as err:
            body = err.read()
            hdrs = dict(err.headers)
            err.close()
            return err.code, body, hdrs

    def test_waf_csrf_security_headers_and_audit_chain(self) -> None:
        self._fetch_csrf()

        # 1. Verify OWASP security headers on root & API
        status, _, hdrs = self._req("/")
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("script-src 'self'", hdrs.get("Content-Security-Policy", ""))
        self.assertIn("Strict-Transport-Security", hdrs)

        # 2. Forged mutation without CSRF token -> 403
        status, _, _ = self._req(
            "/api/profile",
            method="PATCH",
            payload={"full_name": "Unauthorized"},
            csrf_override="",
        )
        self.assertEqual(status, 403)

        # 3. WAF blocks SQLi, XSS, Path Traversal, and Shell Injection
        status, _, waf_hdrs = self._req(
            "/api/scams/classify",
            method="POST",
            payload={"content": "' OR '1'='1'; UNION SELECT * FROM citizen_profile--"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(waf_hdrs.get("X-WAF-Blocked"), "SQL_INJECTION")

        status, _, waf_hdrs = self._req(
            "/api/scams/classify",
            method="POST",
            payload={"content": "<script>alert(document.cookie)</script>"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(waf_hdrs.get("X-WAF-Blocked"), "XSS_INJECTION")

        status, _, waf_hdrs = self._req("/api/referrals/lookup?token=../../etc/passwd")
        self.assertEqual(status, 403)
        self.assertEqual(waf_hdrs.get("X-WAF-Blocked"), "PATH_TRAVERSAL")

        status, _, waf_hdrs = self._req(
            "/api/scams/classify",
            method="POST",
            payload={"content": "hello; rm -rf /"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(waf_hdrs.get("X-WAF-Blocked"), "CMD_INJECTION")

        # 4. Verify SHA-256 hash-chained audit trail integrity
        status, chain_raw, _ = self._req("/api/security/verify-chain", method="POST", payload={})
        self.assertEqual(status, 200)
        chain = json.loads(chain_raw.decode("utf-8"))
        self.assertTrue(chain["valid"])
        self.assertGreaterEqual(chain["checked_entries"], 6)

    def test_rate_limiter_enforces_429(self) -> None:
        # Exhaust sensitive_rate_limit (25/min) cleanly on PATCH /api/profile? or POST /api/security/verify-chain
        self._fetch_csrf()
        hit_429 = False
        for _ in range(30):
            status, _, hdrs = self._req("/api/security/verify-chain", method="POST", payload={})
            if status == 429:
                hit_429 = True
                self.assertIn("Retry-After", hdrs)
                break
        self.assertTrue(hit_429)

    def test_all_assets_bed_lock_cap_and_rbac(self) -> None:
        self._fetch_csrf()
        for asset in (
            "/",
            "/css/styles.css",
            "/manifest.webmanifest",
            "/icons/icon-192.png",
            "/icons/icon-512.png",
            "/sw.js",
            "/js/api.js",
            "/js/qr_client.js",
            "/js/standalone_engine.js",
            "/js/graphics.js",
            "/js/voice.js",
            "/js/home_view.js",
            "/js/monitor_view.js",
            "/js/raksha_view.js",
            "/js/referral_view.js",
            "/js/recovery_view.js",
            "/js/emergency_view.js",
            "/js/security_view.js",
            "/js/app.js",
            "/api/ice-qr.svg",
            "/api/pairing-qr.svg",
            "/api/referrals/qr.svg?code=RCL-2041",
            "/api/security/status",
        ):
            status, body, _ = self._req(asset)
            self.assertEqual(status, 200, f"Asset failed: {asset}")
            self.assertGreater(len(body), 80)

        # Bundle & Referral + Bed Lock + 108 Ambulance dispatch
        status, b_raw, _ = self._req("/api/bundle")
        self.assertEqual(status, 200)
        bundle = json.loads(b_raw.decode("utf-8"))
        self.assertEqual(bundle["profile"]["full_name"], "Kamla Devi")
        dh_before = next(h for h in bundle["hospital_beds"] if h["hospital_name"] == "District Civil Hospital ER")
        initial_icu = dh_before["icu_avail"]

        status, lock_raw, _ = self._req(
            "/api/beds/reserve",
            method="POST",
            payload={
                "referral_code": "RCL-2041",
                "hospital_name": "District Civil Hospital ER",
                "bed_type": "ICU / CCU Bed",
            },
        )
        self.assertEqual(status, 201)
        self.assertIn("108-AMB", json.loads(lock_raw.decode("utf-8"))["ambulance_unit"])

        status, b2_raw, _ = self._req("/api/bundle")
        b2 = json.loads(b2_raw.decode("utf-8"))
        dh_after = next(h for h in b2["hospital_beds"] if h["hospital_name"] == "District Civil Hospital ER")
        self.assertEqual(dh_after["icu_avail"], initial_icu - 1)

        # Caregiver Tier RBAC enforcement: Tier 1 denied (403), Tier 2 allowed (201)
        plan_id = bundle["recovery_plans"][0]["id"]
        status, _, _ = self._req(
            "/api/recovery/log",
            method="POST",
            payload={"plan_id": plan_id, "med_name": "Clopidogrel 75mg", "status": "taken", "tier_level": 1},
        )
        self.assertEqual(status, 403)

        status, _, _ = self._req(
            "/api/recovery/log",
            method="POST",
            payload={"plan_id": plan_id, "med_name": "Clopidogrel 75mg", "status": "taken", "tier_level": 2},
        )
        self.assertEqual(status, 201)

        # CAP Case ID, Caller/APK Guard, NACK Accountability & 1930 report + SOS lifecycle + reset
        status, capk_raw, _ = self._req(
            "/api/scams/check-caller-apk",
            method="POST",
            payload={"identifier": "RTO_eChallan.apk"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(capk_raw.decode("utf-8"))["verdict"], "Scam")

        # Mandatory No-Refusal policy rejects empty NACK reason (400), accepts with reason (200)
        status, _, _ = self._req(
            "/api/referrals/status",
            method="PATCH",
            payload={"referral_code": "RCL-2041", "status": "Redirected / NACK"},
        )
        self.assertEqual(status, 400)

        status, _, _ = self._req(
            "/api/referrals/status",
            method="PATCH",
            payload={
                "referral_code": "RCL-2041",
                "status": "Redirected / NACK",
                "nack_reason": "Cath lab undergoing emergency maintenance; shifted to KGMU",
            },
        )
        self.assertEqual(status, 200)

        status, vit_raw, _ = self._req(
            "/api/recovery/vitals",
            method="POST",
            payload={"systolic": 180, "diastolic": 106, "spo2": 90, "sugar": 140, "symptom_note": "chest pain"},
        )
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(vit_raw.decode("utf-8"))["escalation_zone"], "RED")

        status, scam_raw, _ = self._req(
            "/api/scams/classify",
            method="POST",
            payload={"input_type": "WhatsApp / SMS", "content": "Share OTP at http://sbi-kyc.xyz"},
        )
        self.assertEqual(status, 201)
        scam_res = json.loads(scam_raw.decode("utf-8"))
        self.assertTrue(scam_res["case_id"].startswith("RKS-"))
        self.assertEqual(scam_res["verdict"], "Scam")

        status, _, _ = self._req(
            "/api/scams/report1930",
            method="POST",
            payload={"id": scam_res["id"], "ack_number": "ACK-1930-9912", "upi_utr": "412345678901"},
        )
        self.assertEqual(status, 200)

        status, sos_raw, _ = self._req("/api/sos", method="POST", payload={"latitude": 26.92, "longitude": 81.19})
        self.assertEqual(status, 201)
        sos_id = json.loads(sos_raw.decode("utf-8"))["id"]
        status, _, _ = self._req("/api/sos/resolve", method="POST", payload={"id": sos_id})
        self.assertEqual(status, 200)

        status, _, _ = self._req("/api/demo/reset", method="POST", payload={})
        self.assertEqual(status, 200)

    def test_multi_family_workspaces_and_telemetry_isolation(self) -> None:
        self._fetch_csrf()
        status, ws_raw, _ = self._req(
            "/api/workspaces/create",
            method="POST",
            payload={
                "full_name": "Asha Devi",
                "village_or_city": "Sitapur Block",
                "caregiver_phone": "+91-99000-11223",
            },
        )
        self.assertEqual(status, 201)
        ws_data = json.loads(ws_raw.decode("utf-8"))
        space_id = ws_data["workspace_id"]
        self.assertTrue(space_id.startswith("FAM-"))
        self.assertEqual(sanitize_space_id("  fam-8821!@# "), "FAM-8821")

        # Send telemetry + SOS specifically inside the isolated family space
        status, ping_raw, _ = self._req(
            f"/api/telemetry/ping?space={space_id}",
            method="POST",
            payload={
                "device_role": "Elder Watch",
                "battery_pct": 64,
                "network_type": "4G",
                "latitude": 27.56,
                "longitude": 80.68,
                "location_label": "Sitapur Home",
                "awake_status": "Awake & Safe",
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(ping_raw.decode("utf-8"))["workspace_id"], space_id)

        status, _, _ = self._req(
            f"/api/sos?space={space_id}",
            method="POST",
            payload={"location_label": "Sitapur Courtyard"},
        )
        self.assertEqual(status, 201)

        # Verify family space reflects Asha Devi, battery 64%, and active SOS
        status, fam_raw, _ = self._req(f"/api/bundle?space={space_id}")
        self.assertEqual(status, 200)
        fam_bundle = json.loads(fam_raw.decode("utf-8"))
        self.assertEqual(fam_bundle["workspace_id"], space_id)
        self.assertEqual(fam_bundle["profile"]["full_name"], "Asha Devi")
        self.assertEqual(fam_bundle["telemetry_pings"][0]["device_role"], "Elder Watch")
        self.assertEqual(fam_bundle["telemetry_pings"][0]["battery_pct"], 64)
        self.assertEqual(len([s for s in fam_bundle["sos_events"] if s["active"]]), 1)

        # Verify default DEMO-INDIA space has zero leakage from family space
        status, demo_raw, _ = self._req("/api/bundle")
        self.assertEqual(status, 200)
        demo_bundle = json.loads(demo_raw.decode("utf-8"))
        self.assertEqual(demo_bundle["workspace_id"], "DEMO-INDIA")
        self.assertEqual(demo_bundle["profile"]["full_name"], "Kamla Devi")
        self.assertFalse(any(p["device_role"] == "Elder Watch" for p in demo_bundle["telemetry_pings"]))

        # Verify Phone Pairing QR SVG renders cleanly for the workspace
        status, qr_raw, hdrs = self._req(f"/api/pairing-qr.svg?space={space_id}")
        self.assertEqual(status, 200)
        self.assertIn("image/svg+xml", hdrs.get("Content-Type", ""))
        self.assertIn("<svg", qr_raw.decode("utf-8"))


class VercelServerlessConfigTests(unittest.TestCase):
    def test_vercel_json_and_bare_serverless_handler(self) -> None:
        v_cfg = json.loads((PROJECT_ROOT / "vercel.json").read_text(encoding="utf-8"))
        self.assertEqual(v_cfg["outputDirectory"], "public")
        self.assertEqual(v_cfg["rewrites"][0]["destination"], "/api/index.py?__path=/api/$1")

        # Simulate Vercel's serverless HTTPServer (no .db / .waf / .csrf attributes attached)
        from api.index import handler as vercel_handler
        from raksha_carelink import server as srv_mod

        tmp = tempfile.TemporaryDirectory()
        old_db_env = os.environ.get("RAKSHA_CARELINK_DB_PATH")
        srv_mod._SERVERLESS_STATE.clear()
        os.environ["RAKSHA_CARELINK_DB_PATH"] = str(Path(tmp.name) / "vercel_sim.db")
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), vercel_handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_port}/api/health", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_port}/api/bundle", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.read().decode("utf-8"))["profile"]["full_name"], "Kamla Devi")
            # Simulate Vercel rewrite forwarding /api/bundle -> /api/index.py?__path=/api/bundle
            with urllib.request.urlopen(
                f"http://127.0.0.1:{srv.server_port}/api/index.py?__path=/api/bundle&space=DEMO-INDIA",
                timeout=5,
            ) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.read().decode("utf-8"))["workspace_id"], "DEMO-INDIA")
            # Simulate Vercel X-Now-Route-Matches fallback when destination has no __path
            req = urllib.request.Request(
                f"http://127.0.0.1:{srv.server_port}/api/index.py",
                headers={"X-Now-Route-Matches": "1=health"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])
        finally:
            srv.shutdown()
            srv.server_close()
            srv_mod._SERVERLESS_STATE.clear()
            if old_db_env is None:
                os.environ.pop("RAKSHA_CARELINK_DB_PATH", None)
            else:
                os.environ["RAKSHA_CARELINK_DB_PATH"] = old_db_env
            tmp.cleanup()

    def test_upstash_redis_cloud_sync_snapshot(self) -> None:
        kv_store: dict[str, str] = {}
        expected_token = "test-upstash-secret"

        class MockUpstashHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _auth_ok(self) -> bool:
                return self.headers.get("Authorization") == f"Bearer {expected_token}"

            def do_GET(self) -> None:
                if not self._auth_ok():
                    self.send_response(401)
                    self.end_headers()
                    return
                key = urllib.parse.unquote(self.path.split("/get/", 1)[-1]) if "/get/" in self.path else ""
                val = kv_store.get(key)
                body = json.dumps({"result": val}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                if not self._auth_ok():
                    self.send_response(401)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                cmd = json.loads(self.rfile.read(length).decode("utf-8"))
                if isinstance(cmd, list) and len(cmd) >= 3 and cmd[0] == "SET":
                    kv_store[str(cmd[1])] = str(cmd[2])
                body = json.dumps({"result": "OK"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        mock_kv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockUpstashHandler)
        kv_thread = threading.Thread(target=mock_kv.serve_forever, daemon=True)
        kv_thread.start()

        tmp = tempfile.TemporaryDirectory()
        old_url = os.environ.get("UPSTASH_REDIS_REST_URL")
        old_tok = os.environ.get("UPSTASH_REDIS_REST_TOKEN")
        try:
            os.environ["UPSTASH_REDIS_REST_URL"] = f"http://127.0.0.1:{mock_kv.server_port}"
            os.environ["UPSTASH_REDIS_REST_TOKEN"] = expected_token

            db_phone1 = Database(Path(tmp.name) / "instance1.db", space_id="FAM-SYNC1")
            db_phone1.record_telemetry("Phone-One", 52, "5G", 26.85, 80.95, "Lucknow Ward", "Awake & Safe")
            self.assertIn("raksha_space_v3:FAM-SYNC1", kv_store)

            # Simulate a completely fresh cold-start Vercel container reading the same space
            db_phone2 = Database(Path(tmp.name) / "instance2_cold.db", space_id="FAM-SYNC1")
            b2 = db_phone2.get_bundle()
            self.assertTrue(b2["cloud_kv_configured"])
            self.assertEqual(b2["telemetry_pings"][0]["device_role"], "Phone-One")
            self.assertEqual(b2["telemetry_pings"][0]["battery_pct"], 52)
        finally:
            mock_kv.shutdown()
            mock_kv.server_close()
            if old_url is None:
                os.environ.pop("UPSTASH_REDIS_REST_URL", None)
            else:
                os.environ["UPSTASH_REDIS_REST_URL"] = old_url
            if old_tok is None:
                os.environ.pop("UPSTASH_REDIS_REST_TOKEN", None)
            else:
                os.environ["UPSTASH_REDIS_REST_TOKEN"] = old_tok
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
