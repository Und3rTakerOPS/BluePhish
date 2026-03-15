import datetime
import os
import tempfile
import threading
import time
import json
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

import BluePhish as sim


class PhishingSimulatorTests(unittest.TestCase):
    def _cleanup_temp_file(self, path: str) -> None:
        for _ in range(5):
            try:
                if os.path.exists(path):
                    os.remove(path)
                return
            except PermissionError:
                time.sleep(0.05)

    def _temp_db(self) -> sim.Database:
        handle = tempfile.NamedTemporaryFile(delete=False)
        path = handle.name
        handle.close()
        self.addCleanup(self._cleanup_temp_file, path)
        db = sim.Database(path)
        db.init()
        db.migrate_if_needed()
        return db

    def test_normalize_user_id(self):
        user, trusted = sim.normalize_user_id("alice")
        self.assertEqual(user, "alice")
        self.assertTrue(trusted)

        user, trusted = sim.normalize_user_id("mallory")
        self.assertEqual(user, "unknown")
        self.assertFalse(trusted)

    def test_sanitize_password_storage(self):
        stored, pw_len = sim.sanitize_password_for_storage("Secr3t!")
        self.assertEqual(stored, "[REDACTED]")
        self.assertEqual(pw_len, 7)

    def test_mask_ip(self):
        self.assertEqual(sim.mask_ip("192.168.1.24"), "192.168.1.0")

    def test_parse_training_auth_endpoint(self):
        scenario, action = sim.parse_training_auth_endpoint("/training-auth:mail:report")
        self.assertEqual(scenario, "mail")
        self.assertEqual(action, "report")

        scenario, action = sim.parse_training_auth_endpoint("/login")
        self.assertIsNone(scenario)
        self.assertIsNone(action)

    def test_resolve_dashboard_time_window_custom(self):
        window = sim.resolve_dashboard_time_window("custom", "2026-01-01", "2026-01-05")
        self.assertEqual(window["timeframe"], "custom")
        self.assertEqual(window["label"], "Custom range: 2026-01-01 - 2026-01-05")
        self.assertIsNotNone(window["start_dt"])
        self.assertIsNotNone(window["end_dt"])

    def test_resolve_dashboard_time_window_invalid_custom_fallback(self):
        window = sim.resolve_dashboard_time_window("custom", "2026-02-10", "2026-01-05")
        self.assertEqual(window["timeframe"], "all")
        self.assertTrue("Invalid" in window["error"])

    def test_training_risk_scoring_by_user_and_department(self):
        db = self._temp_db()
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with db.session() as conn:
            conn.execute(
                """
                INSERT INTO clicks(user_id, ip, user_agent, endpoint, click_x, click_y, trusted, time)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("alice", "10.0.0.0", "ua", "/training-auth:cloud:continue", 10, 20, 1, now),
            )
            conn.execute(
                """
                INSERT INTO clicks(user_id, ip, user_agent, endpoint, click_x, click_y, trusted, time)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("alice", "10.0.0.0", "ua", "/training-auth:mail:report", 10, 20, 1, now),
            )

        analysis = sim.SecurityAnalyzer(db).compute()
        self.assertEqual(analysis["training_total_actions"], 2)
        self.assertTrue(any(item["user_id"] == "alice" for item in analysis["training_user_risk"]))
        alice_entry = next(item for item in analysis["training_user_risk"] if item["user_id"] == "alice")
        self.assertEqual(alice_entry["department"], "finance")
        self.assertEqual(alice_entry["risk_score"], 50.0)

    def test_compute_respects_time_window(self):
        db = self._temp_db()
        recent = datetime.datetime.now(datetime.timezone.utc)
        old = recent - datetime.timedelta(days=40)

        with db.session() as conn:
            conn.execute(
                """
                INSERT INTO clicks(user_id, ip, user_agent, endpoint, click_x, click_y, trusted, time)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("alice", "10.0.0.0", "ua", "/training-auth:cloud:continue", 10, 20, 1, recent.isoformat()),
            )
            conn.execute(
                """
                INSERT INTO clicks(user_id, ip, user_agent, endpoint, click_x, click_y, trusted, time)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("alice", "10.0.0.0", "ua", "/training-auth:cloud:report", 10, 20, 1, old.isoformat()),
            )

        start = recent - datetime.timedelta(days=7)
        end = recent + datetime.timedelta(seconds=1)
        analysis = sim.SecurityAnalyzer(db).compute(start, end)
        self.assertEqual(analysis["training_total_actions"], 1)
        self.assertEqual(analysis["training_continue_rate_percent"], 100.0)

    def test_logins_do_not_store_plain_password(self):
        db = self._temp_db()
        db.log_login(
            user_id="alice",
            username="alice",
            password="SuperSecret123",
            ip="10.0.0.55",
            user_agent="ua",
            trusted=True,
        )
        rows = db.get_logins()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["username"], sim.pseudonymize_identifier("alice"))
        self.assertEqual(rows[0]["username_hash"], sim.pseudonymize_identifier("alice"))
        self.assertEqual(rows[0]["password"], "[REDACTED]")
        self.assertEqual(rows[0]["password_len"], len("SuperSecret123"))
        self.assertEqual(rows[0]["ip"], "10.0.0.0")

    def test_retention_purges_old_rows(self):
        db = self._temp_db()
        with db.session() as conn:
            old = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=120)).isoformat()
            conn.execute(
                """
                INSERT INTO clicks(user_id, ip, user_agent, endpoint, click_x, click_y, trusted, time)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("alice", "1.1.1.0", "ua", "/login", 10, 20, 1, old),
            )
        result = db.purge_old_data(90)
        self.assertGreaterEqual(result["deleted_clicks"], 1)

    def test_admin_guard_rate_limit(self):
        db = self._temp_db()
        guard = sim.AdminGuard(db)
        ip = "127.0.0.1"
        for _ in range(guard.MAX_FAILED_IN_WINDOW):
            guard.register_failure(ip)
        allowed, retry_after = guard.can_attempt(ip)
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry_after, 1)

    def test_admin_guard_rate_limit_thread_safety(self):
        db = self._temp_db()
        guard = sim.AdminGuard(db)
        ip = "127.0.0.1"

        workers = []
        for _ in range(20):
            t = threading.Thread(target=guard.register_failure, args=(ip,))
            workers.append(t)
            t.start()

        for t in workers:
            t.join(timeout=2)

        allowed, retry_after = guard.can_attempt(ip)
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry_after, 1)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class PhishingSimulatorHttpIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        handle = tempfile.NamedTemporaryFile(delete=False)
        cls.db_path = handle.name
        handle.close()

        cls.TEST_DB = sim.Database(cls.db_path)
        cls.TEST_DB.init()
        cls.TEST_DB.migrate_if_needed()

        cls._old_db = sim.db
        cls._old_analyzer = sim.analyzer
        cls._old_reporter = sim.reporter
        cls._old_admin_guard = sim.admin_guard
        cls._old_server_db = sim.PhishingServer.database
        cls._old_server_analyzer = sim.PhishingServer.security_analyzer
        cls._old_server_guard = sim.PhishingServer.access_guard
        sim.db = cls.TEST_DB
        sim.analyzer = sim.SecurityAnalyzer(cls.TEST_DB)
        sim.reporter = sim.Reporter(cls.TEST_DB, sim.analyzer)
        sim.admin_guard = sim.AdminGuard(cls.TEST_DB)
        sim.PhishingServer.database = sim.db
        sim.PhishingServer.security_analyzer = sim.analyzer
        sim.PhishingServer.access_guard = sim.admin_guard

        cls._old_admin_token = sim.CONFIG.admin_token
        cls._old_max_post = sim.CONFIG.max_post_body_bytes
        cls._old_cookie_secure = sim.CONFIG.cookie_secure
        cls._old_ttl = sim.CONFIG.session_ttl_minutes

        object.__setattr__(sim.CONFIG, "admin_token", "test-admin-token")
        object.__setattr__(sim.CONFIG, "max_post_body_bytes", 16384)
        object.__setattr__(sim.CONFIG, "cookie_secure", False)
        object.__setattr__(sim.CONFIG, "session_ttl_minutes", 20)
        sim.PhishingServer.session_ttl_minutes = sim.CONFIG.session_ttl_minutes

        cls.server = sim.ThreadingTCPServer(("127.0.0.1", 0), sim.PhishingServer)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

        sim.db = cls._old_db
        sim.analyzer = cls._old_analyzer
        sim.reporter = cls._old_reporter
        sim.admin_guard = cls._old_admin_guard
        sim.PhishingServer.database = cls._old_server_db
        sim.PhishingServer.security_analyzer = cls._old_server_analyzer
        sim.PhishingServer.access_guard = cls._old_server_guard

        object.__setattr__(sim.CONFIG, "admin_token", cls._old_admin_token)
        object.__setattr__(sim.CONFIG, "max_post_body_bytes", cls._old_max_post)
        object.__setattr__(sim.CONFIG, "cookie_secure", cls._old_cookie_secure)
        object.__setattr__(sim.CONFIG, "session_ttl_minutes", cls._old_ttl)
        sim.PhishingServer.session_ttl_minutes = sim.CONFIG.session_ttl_minutes

        for _ in range(10):
            try:
                if os.path.exists(cls.db_path):
                    os.remove(cls.db_path)
                break
            except PermissionError:
                time.sleep(0.05)

    def setUp(self):
        sim.PhishingServer.admin_sessions.clear()
        self.__class__.TEST_DB.clear_admin_fail_state("127.0.0.1")
        self.cookie_jar = CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookie_jar))
        self.no_redirect_opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookie_jar),
            _NoRedirect(),
        )

    def _url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.__class__.port}{path}"

    def _cookie(self, name: str) -> str:
        for item in self.cookie_jar:
            if item.name == name:
                return item.value or ""
        return ""

    def _login_admin(self):
        self.opener.open(self._url("/admin-login"))
        csrf_token = self._cookie(sim.PhishingServer.csrf_cookie_name)
        self.assertTrue(csrf_token)

        payload = urllib.parse.urlencode({"token": "test-admin-token", "csrf": csrf_token}).encode("utf-8")
        req = urllib.request.Request(
            self._url("/admin-login"),
            data=payload,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with self.opener.open(req) as response:
            self.assertEqual(response.status, 200)
            self.assertTrue(response.geturl().endswith("/admin"))
        self.assertTrue(self._cookie(sim.PhishingServer.session_cookie_name))

    def test_admin_login_requires_csrf(self):
        self.opener.open(self._url("/admin-login"))
        payload = urllib.parse.urlencode({"token": "test-admin-token", "csrf": ""}).encode("utf-8")
        req = urllib.request.Request(
            self._url("/admin-login"),
            data=payload,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener.open(req)
        self.assertEqual(ctx.exception.code, 403)

    def test_admin_logout_invalidates_session(self):
        self._login_admin()

        with self.opener.open(self._url("/admin")) as response:
            self.assertEqual(response.status, 200)

        with self.opener.open(self._url("/admin-logout")) as response:
            self.assertEqual(response.status, 200)

        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener.open(self._url("/admin"))
        self.assertEqual(ctx.exception.code, 401)

    def test_payload_too_large_is_rejected(self):
        original = sim.CONFIG.max_post_body_bytes
        original_ethical = sim.CONFIG.ethical_mode
        object.__setattr__(sim.CONFIG, "max_post_body_bytes", 32)
        object.__setattr__(sim.CONFIG, "ethical_mode", False)
        try:
            payload = urllib.parse.urlencode(
                {
                    "user": "alice",
                    "pass": "x" * 120,
                    "cx": "10",
                    "cy": "20",
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                self._url("/auth?id=alice"),
                data=payload,
                method="POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self.opener.open(req)
            self.assertEqual(ctx.exception.code, 413)
        finally:
            object.__setattr__(sim.CONFIG, "max_post_body_bytes", original)
            object.__setattr__(sim.CONFIG, "ethical_mode", original_ethical)

    def test_training_flow_does_not_store_real_password(self):
        with self.opener.open(self._url("/training-login?id=alice&scenario=cloud")) as response:
            self.assertEqual(response.status, 200)

        payload = urllib.parse.urlencode(
            {
                "user": "alice@example.com",
                "action": "report",
                "cx": "33",
                "cy": "44",
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self._url("/training-auth?id=alice&scenario=cloud"),
            data=payload,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with self.opener.open(req) as response:
            self.assertEqual(response.status, 200)

        rows = self.__class__.TEST_DB.get_logins()
        self.assertGreaterEqual(len(rows), 1)
        latest = rows[0]
        self.assertEqual(latest["password"], "")
        self.assertEqual(latest["password_len"], 0)

    def test_report_generation_writes_training_csv(self):
        with self.opener.open(self._url("/training-login?id=alice&scenario=cloud")) as response:
            self.assertEqual(response.status, 200)

        payload = urllib.parse.urlencode(
            {
                "user": "alice@example.com",
                "action": "continue",
                "cx": "10",
                "cy": "20",
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self._url("/training-auth?id=alice&scenario=cloud"),
            data=payload,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with self.opener.open(req) as response:
            self.assertEqual(response.status, 200)

        sim.reporter.generate(privacy_safe=True)
        self.addCleanup(lambda: os.path.exists("training_report.csv") and os.remove("training_report.csv"))
        self.addCleanup(lambda: os.path.exists("report.json") and os.remove("report.json"))
        self.addCleanup(lambda: os.path.exists("clicks_report.csv") and os.remove("clicks_report.csv"))
        self.addCleanup(lambda: os.path.exists("logins_report.csv") and os.remove("logins_report.csv"))

        self.assertTrue(os.path.exists("training_report.csv"))
        self.assertTrue(os.path.exists("report.json"))
        self.assertTrue(os.path.exists("clicks_report.csv"))
        self.assertTrue(os.path.exists("logins_report.csv"))

        with open("report.json", "r", encoding="utf-8") as handle:
            payload_json = json.load(handle)
        self.assertIn("analysis", payload_json)
        self.assertIn("summary", payload_json)

    def test_admin_dashboard_supports_timeframe_query(self):
        self._login_admin()
        with self.opener.open(self._url("/admin?timeframe=7d")) as response:
            self.assertEqual(response.status, 200)
            body = response.read().decode("utf-8", errors="ignore")
        self.assertIn("Time Filter", body)
        self.assertIn("Active filter", body)

    def test_health_endpoint(self):
        with self.opener.open(self._url("/health")) as response:
            self.assertEqual(response.status, 200)
            body = response.read().decode("utf-8", errors="ignore")
        self.assertIn('"status":"ok"', body)

    def test_metrics_endpoint(self):
        self.opener.open(self._url("/health"))
        self.opener.open(self._url("/health"))
        with self.opener.open(self._url("/metrics")) as response:
            self.assertEqual(response.status, 200)
            body = response.read().decode("utf-8", errors="ignore")
        self.assertIn("requests_total", body)
        self.assertIn("requests_get", body)

    def test_ethical_mode_blocks_non_training_login_endpoint(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener.open(self._url("/login?id=alice"))
        self.assertEqual(ctx.exception.code, 403)

    def test_ethical_mode_blocks_non_training_auth_endpoint(self):
        payload = urllib.parse.urlencode(
            {
                "user": "alice",
                "pass": "secret",
                "cx": "10",
                "cy": "20",
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self._url("/auth?id=alice"),
            data=payload,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.opener.open(req)
        self.assertEqual(ctx.exception.code, 403)


if __name__ == "__main__":
    unittest.main()
