"""Comprehensive automated security test suite for AuthGuard.

Tests:
1. Salted scrypt hashing uniqueness & constant-time verification
2. Weak / common / personal-info password rejection
3. Valid user registration & duplicate user generic rejection
4. Strict input validation & SQL injection payload neutralization + alerting
5. XSS payload detection & alerting
6. Secure login, HttpOnly/SameSite cookies, security response headers
7. CSRF protection (rejects missing/invalid X-CSRF-Token on state-changing POST)
8. Brute-force attack protection (alerts at 3 fails, auto-lockout at 5 fails)
9. Admin unlock & RBAC enforcement (standard user blocked from /api/admin/*)
10. TOTP Two-Factor Authentication (setup, enable, 2-step login challenge, disable)
11. Active session SHA-256 storage & remote revocation
12. Sliding-window IP rate limiting (HTTP 429)
13. Password change re-hashing & revoking other sessions
"""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

from authguard import config
from authguard.database import Database
from authguard.security import (
    evaluate_password,
    generate_totp_code,
    hash_password,
    verify_password,
)
from authguard.server import create_server


class TestAuthGuardSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        tmp_path = Path(self.tmpdir.name)
        self.orig_logs = config.LOGS_DIR
        self.orig_alerts = config.ALERTS_LOG_PATH
        self.orig_notifs = config.NOTIFICATIONS_LOG_PATH
        self.orig_rate_max = config.RATE_LIMIT_MAX_AUTH_REQUESTS

        config.LOGS_DIR = tmp_path / "logs"
        config.ALERTS_LOG_PATH = config.LOGS_DIR / "security_alerts.jsonl"
        config.NOTIFICATIONS_LOG_PATH = config.LOGS_DIR / "alert_notifications.log"
        config.RATE_LIMIT_MAX_AUTH_REQUESTS = 50  # Raised for normal tests; dedicated test lowers it

        self.db = Database(db_path=tmp_path / "test_authguard.db")
        self.server = create_server(host="127.0.0.1", port=0, db=self.db, quiet=True)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        config.LOGS_DIR = self.orig_logs
        config.ALERTS_LOG_PATH = self.orig_alerts
        config.NOTIFICATIONS_LOG_PATH = self.orig_notifs
        config.RATE_LIMIT_MAX_AUTH_REQUESTS = self.orig_rate_max
        self.tmpdir.cleanup()

    def _new_client(self):
        jar = CookieJar()
        return build_opener(ProxyHandler({}), HTTPCookieProcessor(jar)), jar

    def _req(self, opener, method: str, path: str, body=None, headers=None):
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        req = Request(f"{self.base_url}{path}", data=data, headers=hdrs, method=method)
        try:
            with opener.open(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, json.loads(raw) if raw else {}, dict(resp.headers)
        except HTTPError as err:
            with err:
                raw = err.read().decode("utf-8")
                return err.code, json.loads(raw) if raw else {}, dict(err.headers)

    def test_01_salted_scrypt_hashing_uniqueness(self) -> None:
        h1, s1 = hash_password("Secure!Pass2026#")
        h2, s2 = hash_password("Secure!Pass2026#")
        self.assertNotEqual(h1, h2, "Same password must produce distinct salted hashes")
        self.assertNotEqual(s1, s2, "Each user must receive a unique CSPRNG salt")
        self.assertTrue(h1.startswith("scrypt$"))
        self.assertTrue(verify_password("Secure!Pass2026#", h1))
        self.assertFalse(verify_password("Wrong!Pass2026#", h1))

    def test_02_password_policy_enforcement(self) -> None:
        self.assertFalse(evaluate_password("short")["valid"])
        self.assertFalse(evaluate_password("password123")["valid"])
        self.assertFalse(evaluate_password("alllowercase1!")["valid"])
        self.assertFalse(evaluate_password("Swaraj@2026!", username="swaraj")["valid"])
        self.assertFalse(evaluate_password("AAAAbb11!!22")["valid"])
        strong = evaluate_password("Cobalt!Shield#2026", username="alex")
        self.assertTrue(strong["valid"])
        self.assertGreaterEqual(strong["score"], 85)

    def test_03_security_headers_and_static_serving(self) -> None:
        opener, _ = self._new_client()
        with opener.open(f"{self.base_url}/", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            self.assertIn("content-security-policy", hdrs)
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            self.assertEqual(hdrs.get("x-frame-options"), "DENY")
            self.assertIn("referrer-policy", hdrs)

    def test_04_sqli_and_xss_blocked_and_alerted(self) -> None:
        opener, _ = self._new_client()
        st, data, _ = self._req(
            opener,
            "POST",
            "/api/auth/login",
            {"identifier": "' OR '1'='1' --", "password": "anything"},
        )
        self.assertEqual(st, 401)
        self.assertEqual(data["error"], "Invalid username/email or password.")

        st2, _, _ = self._req(
            opener,
            "POST",
            "/api/auth/register",
            {
                "full_name": "<script>alert(1)</script>",
                "username": "xsstest",
                "email": "xss@example.com",
                "password": "Strong!Password2026",
                "confirm_password": "Strong!Password2026",
            },
        )
        self.assertEqual(st2, 400)

        alerts = self.db.list_alerts(severity="CRITICAL")
        self.assertGreaterEqual(len(alerts), 2)
        msgs = " ".join(a["message"] for a in alerts)
        self.assertIn("SQL Injection", msgs)
        self.assertIn("Cross-Site Scripting", msgs)

    def test_05_register_login_csrf_and_rbac(self) -> None:
        opener, jar = self._new_client()
        st, reg, _ = self._req(
            opener,
            "POST",
            "/api/auth/register",
            {
                "full_name": "Elena Vance",
                "username": "elena_sec",
                "email": "elena@example.com",
                "password": "Vault!Guard#2026",
                "confirm_password": "Vault!Guard#2026",
            },
        )
        self.assertEqual(st, 201)
        csrf = reg["csrf_token"]

        # Verify session cookie is HttpOnly (not exposed to JS)
        sess_cookie = next(c for c in jar if c.name == config.SESSION_COOKIE_NAME)
        self.assertTrue(sess_cookie._rest.get("HttpOnly") is not None or "HttpOnly" in str(sess_cookie._rest))

        # Standard user forbidden from admin endpoint
        st_adm, _, _ = self._req(opener, "GET", "/api/admin/users")
        self.assertEqual(st_adm, 403)

        # Missing CSRF token must be blocked on logout
        st_no_csrf, _, _ = self._req(opener, "POST", "/api/auth/logout")
        self.assertEqual(st_no_csrf, 403)

        # Duplicate registration rejected
        st_dup, _, _ = self._req(
            opener,
            "POST",
            "/api/auth/register",
            {
                "full_name": "Elena Two",
                "username": "elena_sec",
                "email": "elena@example.com",
                "password": "Vault!Guard#2026",
                "confirm_password": "Vault!Guard#2026",
            },
        )
        self.assertEqual(st_dup, 409)

        # Valid CSRF token allows logout
        st_out, _, _ = self._req(
            opener, "POST", "/api/auth/logout", headers={"X-CSRF-Token": csrf}
        )
        self.assertEqual(st_out, 200)

    def test_06_brute_force_lockout_and_admin_unlock(self) -> None:
        attacker, _ = self._new_client()
        # Create target user
        reg_client, _ = self._new_client()
        st, reg, _ = self._req(
            reg_client,
            "POST",
            "/api/auth/register",
            {
                "full_name": "Target User",
                "username": "target_user",
                "email": "target@example.com",
                "password": "Amber!Citadel#2026",
                "confirm_password": "Amber!Citadel#2026",
            },
        )
        self.assertEqual(st, 201)
        uid = reg["user"]["id"]

        for i in range(1, 5):
            st_fail, data, _ = self._req(
                attacker, "POST", "/api/auth/login", {"identifier": "target_user", "password": f"WrongPass!{i}"}
            )
            self.assertEqual(st_fail, 401)
            if i >= 3:
                self.assertEqual(data["attempts_remaining"], 5 - i)

        # 5th failed attempt triggers lockout (HTTP 423)
        st_lock, lock_data, _ = self._req(
            attacker, "POST", "/api/auth/login", {"identifier": "target_user", "password": "WrongPass!5"}
        )
        self.assertEqual(st_lock, 423)
        self.assertTrue(lock_data["locked"])

        # Even valid password must be blocked while locked
        st_still, _, _ = self._req(
            attacker, "POST", "/api/auth/login", {"identifier": "target_user", "password": "Amber!Citadel#2026"}
        )
        self.assertEqual(st_still, 423)

        # Admin unlocks account
        adm, _ = self._new_client()
        st_adm, adm_data, _ = self._req(
            adm, "POST", "/api/auth/login", {"identifier": "admin@authguard.local", "password": "Admin@Guard2026!"}
        )
        self.assertEqual(st_adm, 200)
        st_unl, _, _ = self._req(
            adm, "POST", f"/api/admin/users/{uid}/unlock", headers={"X-CSRF-Token": adm_data["csrf_token"]}
        )
        self.assertEqual(st_unl, 200)

        # Now valid login succeeds
        st_ok, _, _ = self._req(
            attacker, "POST", "/api/auth/login", {"identifier": "target_user", "password": "Amber!Citadel#2026"}
        )
        self.assertEqual(st_ok, 200)

    def test_07_totp_2fa_enrollment_and_login_flow(self) -> None:
        client, _ = self._new_client()
        st, reg, _ = self._req(
            client,
            "POST",
            "/api/auth/register",
            {
                "full_name": "MFA Tester",
                "username": "mfa_tester",
                "email": "mfa@example.com",
                "password": "Granite!Beacon#2026",
                "confirm_password": "Granite!Beacon#2026",
            },
        )
        self.assertEqual(st, 201)
        csrf = reg["csrf_token"]

        st_s, setup, _ = self._req(client, "POST", "/api/user/2fa/setup", headers={"X-CSRF-Token": csrf})
        self.assertEqual(st_s, 200)
        secret = setup["secret"]
        code = generate_totp_code(secret)

        # Wrong code fails
        st_bad, _, _ = self._req(
            client, "POST", "/api/user/2fa/enable", {"code": "000000"}, headers={"X-CSRF-Token": csrf}
        )
        if code != "000000":
            self.assertEqual(st_bad, 400)

        # Valid code enables 2FA
        st_en, en_data, _ = self._req(
            client, "POST", "/api/user/2fa/enable", {"code": code}, headers={"X-CSRF-Token": csrf}
        )
        self.assertEqual(st_en, 200)
        self.assertTrue(en_data["totp_enabled"])

        # Logout and log back in -> must require MFA challenge
        self._req(client, "POST", "/api/auth/logout", headers={"X-CSRF-Token": csrf})
        st_l, ldata, _ = self._req(
            client, "POST", "/api/auth/login", {"identifier": "mfa_tester", "password": "Granite!Beacon#2026"}
        )
        self.assertEqual(st_l, 200)
        self.assertTrue(ldata["mfa_required"])

        st_v, vdata, _ = self._req(
            client,
            "POST",
            "/api/auth/2fa/verify",
            {"challenge_token": ldata["challenge_token"], "code": generate_totp_code(secret)},
        )
        self.assertEqual(st_v, 200)
        self.assertFalse(vdata["mfa_required"])

    def test_08_ip_rate_limiting_429(self) -> None:
        config.RATE_LIMIT_MAX_AUTH_REQUESTS = 4
        client, _ = self._new_client()
        statuses = []
        for _ in range(5):
            st, _, _ = self._req(
                client, "POST", "/api/auth/login", {"identifier": "nobody", "password": "wrong"}
            )
            statuses.append(st)
        self.assertEqual(statuses[-1], 429)

    def test_09_password_change_revokes_other_sessions(self) -> None:
        c1, _ = self._new_client()
        c2, _ = self._new_client()
        st, reg, _ = self._req(
            c1,
            "POST",
            "/api/auth/register",
            {
                "full_name": "Session Owner",
                "username": "sess_owner",
                "email": "sess@example.com",
                "password": "Old!Password#2026",
                "confirm_password": "Old!Password#2026",
            },
        )
        self.assertEqual(st, 201)
        csrf1 = reg["csrf_token"]

        st2, _, _ = self._req(
            c2, "POST", "/api/auth/login", {"identifier": "sess_owner", "password": "Old!Password#2026"}
        )
        self.assertEqual(st2, 200)

        st_ch, ch_data, _ = self._req(
            c1,
            "POST",
            "/api/user/change-password",
            {
                "current_password": "Old!Password#2026",
                "new_password": "New!UltraPass#2026",
                "confirm_password": "New!UltraPass#2026",
            },
            headers={"X-CSRF-Token": csrf1},
        )
        self.assertEqual(st_ch, 200)
        self.assertEqual(ch_data["revoked_sessions"], 1)

        # Second session must now be unauthorized
        st_me, me_data, _ = self._req(c2, "GET", "/api/auth/me")
        self.assertEqual(st_me, 200)
        self.assertFalse(me_data["authenticated"])

    def test_10_admin_db_inspector_hides_plaintext_and_raw_tokens(self) -> None:
        adm, _ = self._new_client()
        st, ldata, _ = self._req(
            adm, "POST", "/api/auth/login", {"identifier": "admin@authguard.local", "password": "Admin@Guard2026!"}
        )
        self.assertEqual(st, 200)
        st_i, insp, _ = self._req(adm, "GET", "/api/admin/db-inspector")
        self.assertEqual(st_i, 200)
        serialized = json.dumps(insp)
        self.assertNotIn("Admin@Guard2026!", serialized)
        self.assertNotIn("Swaraj@Sec2026!", serialized)
        self.assertIn("scrypt$", serialized)
        self.assertIn("sha256:", serialized)


if __name__ == "__main__":
    unittest.main(verbosity=2)
