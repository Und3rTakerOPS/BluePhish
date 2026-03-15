import datetime
import html
import http.server
import random
import secrets
import threading
import time
import urllib.parse
from typing import Any, Callable


def create_phishing_server(
    *,
    config: Any,
    logger: Any,
    log_event: Callable[..., None],
    database: Any,
    security_analyzer: Any,
    access_guard: Any,
    training_scenarios: dict[str, str],
    normalize_training_scenario: Callable[[str], str],
    normalize_user_id: Callable[[str], tuple[str, bool]],
    safe_int: Callable[[str | None, int], int],
    clamp: Callable[[int, int, int], int],
    filter_rows_by_time: Callable[[list[Any], datetime.datetime | None, datetime.datetime | None], list[Any]],
    resolve_dashboard_time_window: Callable[[str, str, str, datetime.datetime | None], dict],
    parse_training_auth_endpoint: Callable[[str], tuple[str | None, str | None]],
    department_for_user: Callable[[str], str],
    normalize_username_hash: Callable[[str], str],
):
    class PhishingServer(http.server.BaseHTTPRequestHandler):
        server_version = "AwarenessLab/1.0"
        database: Any
        security_analyzer: Any
        access_guard: Any
        admin_sessions: dict[str, datetime.datetime] = {}
        session_lock = threading.Lock()
        session_ttl_minutes = config.session_ttl_minutes
        session_cleanup_interval_seconds = 120
        last_session_cleanup = 0.0
        csrf_cookie_name = "admin_csrf"
        session_cookie_name = "admin_session"
        metrics_lock = threading.Lock()
        metrics: dict[str, int] = {
            "requests_total": 0,
            "requests_get": 0,
            "requests_post": 0,
        }

        @classmethod
        def _metric_inc(cls, key: str, value: int = 1) -> None:
            with cls.metrics_lock:
                cls.metrics[key] = cls.metrics.get(key, 0) + value

        @classmethod
        def _metrics_snapshot(cls) -> dict[str, int]:
            with cls.metrics_lock:
                return dict(cls.metrics)

        def log_message(self, format: str, *args) -> None:
            log_event(
                logger,
                20,
                "http.request",
                client=self.address_string(),
                method=self.command,
                path=self.path,
                detail=(format % args),
            )

        def _client_ip(self) -> str:
            return self.client_address[0] if self.client_address else "unknown"

        def _client_ua(self) -> str:
            return self.headers.get("User-Agent", "")

        def _write_html(
            self,
            payload: str,
            status: int = 200,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            self._metric_inc(f"responses_status_{status}")
            body = payload.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
            )
            if extra_headers:
                for key, value in extra_headers:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _write_text(
            self,
            payload: str,
            status: int = 200,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None:
            self._metric_inc(f"responses_status_{status}")
            body = payload.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            if extra_headers:
                for key, value in extra_headers:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _cookie_value(self, name: str) -> str:
            cookie_header = self.headers.get("Cookie", "")
            for chunk in cookie_header.split(";"):
                key, _, value = chunk.strip().partition("=")
                if key == name:
                    return value
            return ""

        def _cookie_attrs(self, max_age: int, http_only: bool = True) -> str:
            attrs = [f"Max-Age={max_age}", "Path=/", "SameSite=Strict"]
            if http_only:
                attrs.append("HttpOnly")
            if config.cookie_secure:
                attrs.append("Secure")
            return "; ".join(attrs)

        def _cookie_expire_attrs(self, http_only: bool = True) -> str:
            attrs = ["Max-Age=0", "Path=/", "SameSite=Strict"]
            if http_only:
                attrs.append("HttpOnly")
            if config.cookie_secure:
                attrs.append("Secure")
            return "; ".join(attrs)

        def _cleanup_expired_sessions(self) -> None:
            now_ts = time.time()
            if now_ts - self.last_session_cleanup < self.session_cleanup_interval_seconds:
                return

            now_dt = datetime.datetime.now(datetime.timezone.utc)
            with self.session_lock:
                expired = [token for token, expiry in self.admin_sessions.items() if now_dt >= expiry]
                for token in expired:
                    self.admin_sessions.pop(token, None)
                self.last_session_cleanup = now_ts

        def _read_request_body(self) -> str | None:
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                self._write_text("Length Required", status=411)
                return None

            content_length = safe_int(raw_len, -1)
            if content_length < 0:
                self._write_text("Bad Request", status=400)
                return None
            if content_length > config.max_post_body_bytes:
                self._write_text("Payload Too Large", status=413)
                return None

            return self.rfile.read(content_length).decode("utf-8", errors="replace")

        def _admin_cookie(self) -> str:
            return self._cookie_value(self.session_cookie_name)

        def _is_admin_authorized(self) -> bool:
            self._cleanup_expired_sessions()
            token = self._admin_cookie()
            if not token:
                return False
            now_ts = datetime.datetime.now(datetime.timezone.utc)
            with self.session_lock:
                expiry = self.admin_sessions.get(token)
                if expiry is None:
                    return False
                if now_ts >= expiry:
                    self.admin_sessions.pop(token, None)
                    return False
                return True

        def _create_admin_session(self) -> str:
            self._cleanup_expired_sessions()
            token = secrets.token_urlsafe(24)
            expiry = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
                minutes=self.session_ttl_minutes
            )
            with self.session_lock:
                self.admin_sessions[token] = expiry
            return token

        def _invalidate_admin_session(self) -> None:
            token = self._admin_cookie()
            if not token:
                return
            with self.session_lock:
                self.admin_sessions.pop(token, None)

        def _new_csrf_token(self) -> str:
            return secrets.token_urlsafe(18)

        def _csrf_cookie(self) -> str:
            return self._cookie_value(self.csrf_cookie_name)

        def _csrf_headers(self, csrf_token: str) -> list[tuple[str, str]]:
            value = f"{self.csrf_cookie_name}={csrf_token}; {self._cookie_attrs(max_age=600, http_only=False)}"
            return [("Set-Cookie", value)]

        def _is_valid_csrf(self, form_data: dict[str, list[str]]) -> bool:
            form_token = form_data.get("csrf", [""])[0]
            cookie_token = self._csrf_cookie()
            return bool(form_token) and bool(cookie_token) and secrets.compare_digest(form_token, cookie_token)

        def _render_admin_login(self, csrf_token: str, error: str = "") -> str:
            error_html = f"<p style='color:#b10000;'>{html.escape(error)}</p>" if error else ""
            return f"""
<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\">
  <title>Admin Login</title>
  <style>
    body {{ font-family: Segoe UI, sans-serif; margin: 0; display: grid; place-items: center; min-height: 100vh; background: #f0f4fa; }}
    .panel {{ background: #fff; border: 1px solid #cfd8ea; border-radius: 10px; padding: 24px; width: min(420px, 92vw); }}
    input {{ width: 100%; box-sizing: border-box; padding: 10px; margin: 8px 0 14px; }}
    button {{ width: 100%; padding: 10px; border: 0; border-radius: 6px; background: #144ea8; color: #fff; }}
  </style>
</head>
<body>
  <form class=\"panel\" method=\"post\" action=\"/admin-login\">
    <h2>Admin Access</h2>
    <p>Enter the admin token configured via environment variable.</p>
    {error_html}
        <input type=\"hidden\" name=\"csrf\" value=\"{html.escape(csrf_token)}\">
    <label>Admin token</label>
    <input name=\"token\" type=\"password\" required autocomplete=\"off\">
    <button type=\"submit\">Sign in</button>
  </form>
</body>
</html>
"""

        def _render_home(self) -> str:
            return """
<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\">
  <title>Security Awareness Lab</title>
  <style>
    body { font-family: Segoe UI, sans-serif; max-width: 900px; margin: 40px auto; padding: 0 16px; }
    code { background: #f4f4f4; padding: 2px 6px; border-radius: 4px; }
    .card { border: 1px solid #ddd; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
  </style>
</head>
<body>
  <h1>Security Awareness Platform</h1>
  <div class=\"card\">
    <p>Local lab for phishing simulation and behavioral analysis.</p>
    <p>Simulated login: <code>/login?id=alice</code></p>
        <p>Ethical training: <code>/training-login?id=alice&amp;scenario=cloud</code></p>
        <p>Admin dashboard: <code>/admin</code> (requires authenticated session)</p>
        <p>Admin login: <code>/admin-login</code></p>
  </div>
</body>
</html>
"""

        def _render_training_login(self, user_id: str, scenario: str) -> str:
            safe_user = html.escape(user_id)
            scenario_label = html.escape(training_scenarios.get(scenario, training_scenarios["cloud"]))
            return f"""
<!doctype html>
<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Security Training - Simulation</title></head>
<body style=\"font-family: Segoe UI, sans-serif; margin: 40px;\">
    <form action=\"/training-auth?id={safe_user}&scenario={html.escape(scenario)}\" method=\"post\" id=\"trainingForm\">
        <h2>{scenario_label}</h2>
        <p>Campaign user: {safe_user}</p>
        <p>This page is an internal simulation. Do not enter real passwords.</p>
        <label>Corporate email</label><input name=\"user\" required autocomplete=\"off\" placeholder=\"name.surname@company.local\">
        <label><input type=\"radio\" name=\"action\" value=\"report\" checked> I report it to the security team</label>
        <label><input type=\"radio\" name=\"action\" value=\"continue\"> I continue without verification</label>
        <input type=\"hidden\" name=\"cx\" id=\"cx\" value=\"0\"><input type=\"hidden\" name=\"cy\" id=\"cy\" value=\"0\">
        <button type=\"submit\">Submit training response</button>
    </form>
</body></html>
"""

        def _render_login(self, user_id: str) -> str:
            safe_user = html.escape(user_id)
            return f"""
<!doctype html>
<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Corporate Access</title></head>
<body style=\"font-family: Segoe UI, sans-serif; margin: 40px;\">
  <form action=\"/auth?id={safe_user}\" method=\"post\" id=\"loginForm\">
    <h2>Corporate Portal</h2>
    <p>User session: {safe_user}</p>
    <label>Username</label><input name=\"user\" required autocomplete=\"off\">
    <label>Password</label><input name=\"pass\" type=\"password\" required>
    <input type=\"hidden\" name=\"cx\" id=\"cx\" value=\"0\"><input type=\"hidden\" name=\"cy\" id=\"cy\" value=\"0\">
    <button type=\"submit\">Login</button>
  </form>
</body></html>
"""

        def _render_dashboard(self, timeframe: str = "all", start_date: str = "", end_date: str = "") -> str:
            window = resolve_dashboard_time_window(timeframe, start_date, end_date, None)
            clicks = self.database.get_clicks_window(window["start_dt"], window["end_dt"], limit=300)
            logins = self.database.get_logins_window(window["start_dt"], window["end_dt"], limit=50)
            analysis = self.security_analyzer.compute(window["start_dt"], window["end_dt"])

            selected_all = "selected" if window["timeframe"] == "all" else ""
            selected_7d = "selected" if window["timeframe"] == "7d" else ""
            selected_30d = "selected" if window["timeframe"] == "30d" else ""
            selected_custom = "selected" if window["timeframe"] == "custom" else ""

            points = []
            for row in clicks:
                x = clamp(safe_int(str(row["click_x"]), 0), 0, 100)
                y = clamp(safe_int(str(row["click_y"]), 0), 0, 100)
                points.append((x, y, row["user_id"]))

            dots = "\n".join(
                f"<div class='dot' title='user={html.escape(str(user))} x={x} y={y}' style='left:{x}%; top:{y}%;'></div>"
                for x, y, user in points
            )

            click_rows = "\n".join(
                (
                    "<tr>"
                    f"<td>{row['id']}</td>"
                    f"<td>{html.escape(str(row['user_id']))}</td>"
                    f"<td>{html.escape(str(row['ip']))}</td>"
                    f"<td>{html.escape(str(row['endpoint']))}</td>"
                    f"<td>({row['click_x']},{row['click_y']})</td>"
                    f"<td>{html.escape(str(row['time']))}</td>"
                    "</tr>"
                )
                for row in clicks[:50]
            )

            login_rows = "\n".join(
                (
                    f"<tr>"
                    f"<td>{row['id']}</td>"
                    f"<td>{html.escape(str(row['user_id']))}</td>"
                    f"<td>{html.escape(normalize_username_hash(str(row['username_hash'] or row['username'] or '')))}</td>"
                    f"<td>{'*' * safe_int(str(row['password_len']), 0)}</td>"
                    f"<td>{html.escape(str(row['ip']))}</td>"
                    f"<td>{'yes' if safe_int(str(row['trusted']), 0) == 1 else 'no'}</td>"
                    f"<td>{html.escape(str(row['time']))}</td>"
                    f"</tr>"
                )
                for row in logins
            )

            return f"""
<!doctype html>
<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Admin Dashboard</title>
<style>
body {{ font-family: Segoe UI, sans-serif; margin: 0; background: #f3f6fc; }}
.wrap {{ max-width: 1200px; margin: 24px auto; padding: 0 16px; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }}
.card {{ background: white; border: 1px solid #d6ddeb; border-radius: 10px; padding: 14px; }}
.map {{ position: relative; height: 280px; border: 1px solid #cfd8ea; border-radius: 8px; background: radial-gradient(circle at 20% 20%, #dce8ff 0, #dce8ff 30%, #eef3ff 100%); overflow: hidden; }}
.dot {{ position: absolute; width: 8px; height: 8px; border-radius: 999px; background: #ca2b2b; transform: translate(-50%, -50%); opacity: 0.8; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th, td {{ border: 1px solid #d6ddeb; padding: 6px; text-align: left; }}
th {{ background: #edf2ff; }}
</style></head>
<body><div class=\"wrap\"><h1>Security Dashboard</h1>
<div class="card"><form method="get" action="/admin"><label><b>Time Filter</b></label>
<select name=\"timeframe\"><option value=\"all\" {selected_all}>All time</option><option value=\"7d\" {selected_7d}>Last 7 days</option><option value=\"30d\" {selected_30d}>Last 30 days</option><option value=\"custom\" {selected_custom}>Custom range</option></select>
<input type=\"date\" name=\"start\" value=\"{html.escape(window['start_date'])}\"><input type=\"date\" name=\"end\" value=\"{html.escape(window['end_date'])}\"><button type=\"submit\">Apply</button></form></div>
<div class="card" style="margin-top:12px;"><b>Active filter:</b> {html.escape(window['label'])}</div>
<div class=\"grid\"><div class=\"card\"><b>Click Events</b><div>{analysis['total_click_events']}</div></div><div class=\"card\"><b>Login Events</b><div>{analysis['total_login_events']}</div></div><div class=\"card\"><b>Click Rate</b><div>{analysis['click_rate_percent']}%</div></div><div class=\"card\"><b>Compromise Rate</b><div>{analysis['compromise_rate_percent']}%</div></div></div>
<div class=\"card\" style=\"margin-top:12px;\"><h3>Click Map</h3><div class=\"map\">{dots}</div></div>
<div class=\"card\" style=\"margin-top:12px;\"><h3>Latest Clicks</h3><table><thead><tr><th>ID</th><th>User</th><th>IP</th><th>Endpoint</th><th>XY</th><th>Time</th></tr></thead><tbody>{click_rows}</tbody></table></div>
<div class=\"card\" style=\"margin-top:12px;\"><h3>Latest Logins</h3><table><thead><tr><th>ID</th><th>User</th><th>Username</th><th>Password</th><th>IP</th><th>Trusted</th><th>Time</th></tr></thead><tbody>{login_rows}</tbody></table></div>
</div></body></html>
"""

        def do_GET(self) -> None:
            self._metric_inc("requests_total")
            self._metric_inc("requests_get")
            parsed = urllib.parse.urlparse(self.path)
            route = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            if route == "/health":
                self._write_text('{"status":"ok"}', status=200)
                return

            if route == "/metrics":
                snapshot = self._metrics_snapshot()
                lines = [f"{key} {value}" for key, value in sorted(snapshot.items())]
                self._write_text("\n".join(lines), status=200)
                return

            if route == "/":
                self._write_html(self._render_home())
                return

            if route == "/login":
                if config.ethical_mode:
                    self._write_text(
                        "Endpoint /login is disabled in ethical mode. Use /training-login.",
                        status=403,
                    )
                    return

                raw_user_id = query.get("id", ["unknown"])[0]
                user_id, trusted = normalize_user_id(raw_user_id)
                ip = self._client_ip()
                ua = self._client_ua()

                self.database.log_click(
                    user_id=user_id,
                    ip=ip,
                    user_agent=ua,
                    endpoint="/login",
                    click_x=random.randint(0, 100),
                    click_y=random.randint(0, 100),
                    trusted=trusted,
                )
                self._write_html(self._render_login(user_id))
                return

            if route == "/training-login":
                raw_user_id = query.get("id", ["unknown"])[0]
                scenario = normalize_training_scenario(query.get("scenario", ["cloud"])[0])
                user_id, trusted = normalize_user_id(raw_user_id)
                ip = self._client_ip()
                ua = self._client_ua()

                self.database.log_click(
                    user_id=user_id,
                    ip=ip,
                    user_agent=ua,
                    endpoint=f"/training-login:{scenario}",
                    click_x=random.randint(0, 100),
                    click_y=random.randint(0, 100),
                    trusted=trusted,
                )
                self._write_html(self._render_training_login(user_id, scenario))
                return

            if route == "/admin-login":
                csrf_token = self._new_csrf_token()
                self._write_html(
                    self._render_admin_login(csrf_token),
                    extra_headers=self._csrf_headers(csrf_token),
                )
                return

            if route == "/admin-logout":
                ip = self._client_ip()
                self._invalidate_admin_session()
                self.database.log_admin_access(ip, True, "logout", "ok")
                self._write_html(
                    """
<!doctype html>
<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Logout</title></head>
<body style=\"font-family: Segoe UI, sans-serif; margin: 40px;\">
    <h2>Logout completed</h2>
    <p>Administrative session ended.</p>
    <p><a href=\"/admin-login\">Back to admin login</a></p>
</body>
</html>
""",
                    extra_headers=[
                        ("Set-Cookie", f"{self.session_cookie_name}=; {self._cookie_expire_attrs(http_only=True)}"),
                        ("Set-Cookie", f"{self.csrf_cookie_name}=; {self._cookie_expire_attrs(http_only=False)}"),
                    ],
                )
                return

            if route == "/admin":
                if not self._is_admin_authorized():
                    csrf_token = self._new_csrf_token()
                    self._write_html(
                        self._render_admin_login(csrf_token, "Admin session required."),
                        status=401,
                        extra_headers=self._csrf_headers(csrf_token),
                    )
                    return
                timeframe = query.get("timeframe", ["all"])[0]
                start_date = query.get("start", [""])[0]
                end_date = query.get("end", [""])[0]
                self._write_html(
                    self._render_dashboard(timeframe=timeframe, start_date=start_date, end_date=end_date)
                )
                return

            self._write_text("Server is running")

        def do_POST(self) -> None:
            self._metric_inc("requests_total")
            self._metric_inc("requests_post")
            parsed = urllib.parse.urlparse(self.path)
            route = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            if route == "/admin-login":
                ip = self._client_ip()
                if not config.admin_token:
                    self._write_text("Admin login unavailable: PHISHING_ADMIN_TOKEN is not set", status=503)
                    return

                allowed, retry_after = self.access_guard.can_attempt(ip)
                if not allowed:
                    self.database.log_admin_access(ip, False, "login", f"rate_limited retry_after={retry_after}")
                    self._write_text(
                        "Too many attempts",
                        status=429,
                        extra_headers=[("Retry-After", str(retry_after))],
                    )
                    return

                payload = self._read_request_body()
                if payload is None:
                    return
                data = urllib.parse.parse_qs(payload)

                if not self._is_valid_csrf(data):
                    self.database.log_admin_access(ip, False, "login", "csrf_invalid")
                    csrf_token = self._new_csrf_token()
                    self._write_html(
                        self._render_admin_login(csrf_token, "Invalid form session. Please retry."),
                        status=403,
                        extra_headers=self._csrf_headers(csrf_token),
                    )
                    return

                supplied = data.get("token", [""])[0]

                if not secrets.compare_digest(supplied, config.admin_token):
                    self.access_guard.register_failure(ip)
                    self.database.log_admin_access(ip, False, "login", "invalid_token")
                    csrf_token = self._new_csrf_token()
                    self._write_html(
                        self._render_admin_login(csrf_token, "Invalid token."),
                        status=401,
                        extra_headers=self._csrf_headers(csrf_token),
                    )
                    return

                self.access_guard.register_success(ip)
                self.database.log_admin_access(ip, True, "login", "ok")
                session_token = self._create_admin_session()
                self.send_response(302)
                self.send_header("Location", "/admin")
                self.send_header(
                    "Set-Cookie",
                    f"{self.session_cookie_name}={session_token}; "
                    f"{self._cookie_attrs(max_age=self.session_ttl_minutes * 60, http_only=True)}",
                )
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return

            if route != "/auth":
                if route != "/training-auth":
                    self._write_text("Not Found", status=404)
                    return

                payload = self._read_request_body()
                if payload is None:
                    return
                data = urllib.parse.parse_qs(payload)

                raw_user_id = query.get("id", ["unknown"])[0]
                scenario = normalize_training_scenario(query.get("scenario", ["cloud"])[0])
                user_id, trusted_user = normalize_user_id(raw_user_id)
                username = data.get("user", [""])[0].strip()
                action = data.get("action", ["report"])[0].strip().lower()
                if action not in {"report", "continue"}:
                    action = "report"

                click_x_raw = data.get("cx", [None])[0]
                click_y_raw = data.get("cy", [None])[0]
                click_x = clamp(safe_int(click_x_raw, random.randint(0, 100)), 0, 100)
                click_y = clamp(safe_int(click_y_raw, random.randint(0, 100)), 0, 100)
                trusted_click = click_x_raw is not None and click_y_raw is not None
                trusted = trusted_user and trusted_click

                ip = self._client_ip()
                ua = self._client_ua()

                self.database.log_click(
                    user_id=user_id,
                    ip=ip,
                    user_agent=ua,
                    endpoint=f"/training-auth:{scenario}:{action}",
                    click_x=click_x,
                    click_y=click_y,
                    trusted=trusted,
                )

                simulated_secret = ""
                if action == "continue":
                    simulated_secret = "__SIMULATED_RISK_ACTION__"

                self.database.log_login(
                    user_id=user_id,
                    username=username,
                    password=simulated_secret,
                    ip=ip,
                    user_agent=ua,
                    trusted=trusted,
                )

                if action == "report":
                    self._write_html(
                        """
<!doctype html>
<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Training completed</title></head>
<body style=\"font-family: Segoe UI, sans-serif; margin: 40px;\">
    <h2>Great choice</h2>
    <p>You correctly reported the suspicious attempt to the security team.</p>
    <p>Your behavior was recorded only for aggregated training analytics.</p>
</body>
</html>
"""
                    )
                    return

                self._write_html(
                    """
<!doctype html>
<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Training debrief</title></head>
<body style=\"font-family: Segoe UI, sans-serif; margin: 40px;\">
    <h2>Immediate debrief</h2>
    <p>This was a corporate awareness simulation.</p>
    <p>In real scenarios, verify sender, domain, and urgency before proceeding.</p>
    <p>No real password was collected.</p>
</body>
</html>
"""
                )
                return

            if config.ethical_mode:
                self._write_text(
                    "Endpoint /auth is disabled in ethical mode. Use /training-auth.",
                    status=403,
                )
                return

            payload = self._read_request_body()
            if payload is None:
                return
            data = urllib.parse.parse_qs(payload)

            raw_user_id = query.get("id", ["unknown"])[0]
            user_id, trusted_user = normalize_user_id(raw_user_id)
            username = data.get("user", [""])[0].strip()
            password = data.get("pass", [""])[0]

            click_x_raw = data.get("cx", [None])[0]
            click_y_raw = data.get("cy", [None])[0]
            click_x = clamp(safe_int(click_x_raw, random.randint(0, 100)), 0, 100)
            click_y = clamp(safe_int(click_y_raw, random.randint(0, 100)), 0, 100)
            trusted_click = click_x_raw is not None and click_y_raw is not None
            trusted = trusted_user and trusted_click

            ip = self._client_ip()
            ua = self._client_ua()

            self.database.log_click(
                user_id=user_id,
                ip=ip,
                user_agent=ua,
                endpoint="/auth",
                click_x=click_x,
                click_y=click_y,
                trusted=trusted,
            )
            self.database.log_login(
                user_id=user_id,
                username=username,
                password=password,
                ip=ip,
                user_agent=ua,
                trusted=trusted,
            )

            self._write_html(
                """
<!doctype html>
<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Confirmation</title></head>
<body style=\"font-family: Segoe UI, sans-serif; margin: 40px;\">
    <h2>Access completed</h2>
    <p>Session recorded.</p>
</body>
</html>
"""
            )

    PhishingServer.database = database
    PhishingServer.security_analyzer = security_analyzer
    PhishingServer.access_guard = access_guard
    return PhishingServer
