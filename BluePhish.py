"""
BluePhish
Author signature: Eliad
Attribution notice: do not remove or alter this signature without the author's explicit consent.
"""

import datetime
import hashlib
import random
import smtplib
import sqlite3
import time
import urllib.parse
from contextlib import contextmanager
from email.mime.text import MIMEText

from app_config import Config, load_dotenv, validate_runtime_config
from analytics_engine import SecurityAnalyzer as BaseSecurityAnalyzer
from db_backfill import backfill_username_hash
from export_utils import write_clicks_csv, write_json, write_logins_csv
from reporter_engine import Reporter as BaseReporter
from server_http import create_phishing_server
from server_support import AdminGuard, ThreadingTCPServer
from structured_logging import configure_logging, log_event

# =========================================================
# CONFIG
# =========================================================

load_dotenv()
CONFIG = Config()
LOGGER = configure_logging(CONFIG.log_file, CONFIG.log_level)

TARGET_USERS = {
    "alice": "alice@example.com",
    "bob": "bob@example.com",
    "carol": "carol@example.com",
}

TARGET_USER_DEPARTMENTS = {
    "alice": "finance",
    "bob": "hr",
    "carol": "operations",
}

TRAINING_SCENARIOS = {
    "cloud": "Corporate cloud account access",
    "mail": "Corporate email account verification",
    "documents": "Confidential document sharing",
}

PHISHING_SUBJECTS = [
    "Action required: verify {scenario} by {deadline}",
    "Internal operations confirmation - {scenario}",
    "IT follow-up: access check for {scenario}",
]

PHISHING_TEMPLATES = [
    """
Hello colleague,

Simulated scenario: {scenario}
Link training: {link}
Recommended deadline: {deadline}
""",
]


def normalize_training_scenario(raw: str) -> str:
    scenario = (raw or "").strip().lower()
    return scenario if scenario in TRAINING_SCENARIOS else "cloud"


def department_for_user(user_id: str) -> str:
    return TARGET_USER_DEPARTMENTS.get((user_id or "").strip().lower(), "unknown")


def parse_training_auth_endpoint(endpoint: str) -> tuple[str | None, str | None]:
    value = (endpoint or "").strip().lower()
    if not value.startswith("/training-auth:"):
        return None, None

    parts = value.split(":")
    if len(parts) < 3:
        return None, None

    scenario = normalize_training_scenario(parts[1])
    action = parts[2]
    if action not in {"report", "continue"}:
        return scenario, None
    return scenario, action


def risk_band(score: float) -> str:
    if score >= 70.0:
        return "high"
    if score >= 40.0:
        return "medium"
    return "low"


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def parse_iso(value: str) -> datetime.datetime | None:
    try:
        return datetime.datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def parse_date_yyyy_mm_dd(value: str) -> datetime.datetime | None:
    raw = (value or "").strip()
    if not raw:
        return None
    try:
        date_part = datetime.datetime.strptime(raw, "%Y-%m-%d").date()
        return datetime.datetime.combine(date_part, datetime.time.min, tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def filter_rows_by_time(
    rows: list[sqlite3.Row],
    start_dt: datetime.datetime | None,
    end_dt: datetime.datetime | None,
) -> list[sqlite3.Row]:
    if start_dt is None or end_dt is None:
        return rows

    filtered = []
    for row in rows:
        ts = parse_iso(str(row["time"]))
        if ts is None:
            continue
        if start_dt <= ts <= end_dt:
            filtered.append(row)
    return filtered


def resolve_dashboard_time_window(
    timeframe: str,
    start_date: str,
    end_date: str,
    now_dt: datetime.datetime | None = None,
) -> dict:
    now_value = now_dt or datetime.datetime.now(datetime.timezone.utc)
    tf = (timeframe or "all").strip().lower()
    start_raw = (start_date or "").strip()
    end_raw = (end_date or "").strip()

    if tf == "7d":
        start_dt = now_value - datetime.timedelta(days=7)
        end_dt = now_value
        return {
            "timeframe": "7d",
            "start_dt": start_dt,
            "end_dt": end_dt,
            "start_date": start_dt.date().isoformat(),
            "end_date": end_dt.date().isoformat(),
            "label": "Last 7 days",
            "error": "",
        }

    if tf == "30d":
        start_dt = now_value - datetime.timedelta(days=30)
        end_dt = now_value
        return {
            "timeframe": "30d",
            "start_dt": start_dt,
            "end_dt": end_dt,
            "start_date": start_dt.date().isoformat(),
            "end_date": end_dt.date().isoformat(),
            "label": "Last 30 days",
            "error": "",
        }

    if tf == "custom":
        start_dt = parse_date_yyyy_mm_dd(start_raw)
        end_base = parse_date_yyyy_mm_dd(end_raw)
        if start_dt is None or end_base is None or start_dt > end_base:
            return {
                "timeframe": "all",
                "start_dt": None,
                "end_dt": None,
                "start_date": "",
                "end_date": "",
                "label": "All time",
                "error": "Invalid custom range. Fallback: all time.",
            }

        end_dt = end_base + datetime.timedelta(days=1) - datetime.timedelta(microseconds=1)
        return {
            "timeframe": "custom",
            "start_dt": start_dt,
            "end_dt": end_dt,
            "start_date": start_raw,
            "end_date": end_raw,
            "label": f"Custom range: {start_raw} - {end_raw}",
            "error": "",
        }

    return {
        "timeframe": "all",
        "start_dt": None,
        "end_dt": None,
        "start_date": "",
        "end_date": "",
        "label": "All time",
        "error": "",
    }


def safe_int(value: str | None, fallback: int) -> int:
    try:
        return int(value) if value is not None else fallback
    except ValueError:
        return fallback


def clamp(value: int, low: int, high: int) -> int:
    return max(low, min(value, high))


def normalize_user_id(raw_user_id: str) -> tuple[str, bool]:
    user_id = (raw_user_id or "").strip().lower()
    if user_id in TARGET_USERS:
        return user_id, True
    return "unknown", False


def sanitize_password_for_storage(password: str) -> tuple[str, int]:
    pw_len = len(password or "")
    if pw_len == 0:
        return "", 0
    return "[REDACTED]", pw_len


def pseudonymize_identifier(value: str) -> str:
    data = (value or "").encode("utf-8", errors="ignore")
    return hashlib.sha256(data).hexdigest()[:12]


def normalize_username_hash(value: str) -> str:
    raw = (value or "").strip().lower()
    if not raw:
        return ""
    if len(raw) == 12 and all(ch in "0123456789abcdef" for ch in raw):
        return raw
    return pseudonymize_identifier(raw)


def mask_ip(ip: str) -> str:
    if not ip:
        return ""
    if "." in ip:
        parts = ip.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0"
    if ":" in ip:
        parts = ip.split(":")
        return ":".join(parts[:4]) + "::"
    return ip


# =========================================================
# DATABASE
# =========================================================


class Database:
    def __init__(self, path: str):
        self.path = path

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        return conn

    @contextmanager
    def session(self):
        conn = self.connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def _window_iso_bounds(
        start_dt: datetime.datetime | None,
        end_dt: datetime.datetime | None,
    ) -> tuple[str | None, str | None]:
        if start_dt is None or end_dt is None:
            return None, None
        return start_dt.isoformat(), end_dt.isoformat()

    def init(self) -> None:
        with self.session() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS clicks(
                    id INTEGER PRIMARY KEY,
                    user_id TEXT,
                    ip TEXT,
                    user_agent TEXT,
                    endpoint TEXT,
                    click_x INTEGER,
                    click_y INTEGER,
                    trusted INTEGER DEFAULT 1,
                    time TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS logins(
                    id INTEGER PRIMARY KEY,
                    user_id TEXT,
                    username TEXT,
                    username_hash TEXT,
                    password TEXT,
                    password_len INTEGER DEFAULT 0,
                    ip TEXT,
                    user_agent TEXT,
                    trusted INTEGER DEFAULT 1,
                    time TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS admin_access_audit(
                    id INTEGER PRIMARY KEY,
                    ip TEXT,
                    success INTEGER,
                    action TEXT,
                    detail TEXT,
                    time TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS admin_rate_limit(
                    ip TEXT PRIMARY KEY,
                    fail_count INTEGER,
                    first_fail_time TEXT
                )
                """
            )

    def migrate_if_needed(self) -> None:
        with self.session() as conn:
            click_columns = {row[1] for row in conn.execute("PRAGMA table_info(clicks)").fetchall()}
            login_columns = {row[1] for row in conn.execute("PRAGMA table_info(logins)").fetchall()}

            if "endpoint" not in click_columns:
                conn.execute("ALTER TABLE clicks ADD COLUMN endpoint TEXT DEFAULT '/login'")
            if "click_x" not in click_columns:
                conn.execute("ALTER TABLE clicks ADD COLUMN click_x INTEGER DEFAULT 0")
            if "click_y" not in click_columns:
                conn.execute("ALTER TABLE clicks ADD COLUMN click_y INTEGER DEFAULT 0")
            if "trusted" not in click_columns:
                conn.execute("ALTER TABLE clicks ADD COLUMN trusted INTEGER DEFAULT 1")

            if "ip" not in login_columns:
                conn.execute("ALTER TABLE logins ADD COLUMN ip TEXT DEFAULT ''")
            if "user_agent" not in login_columns:
                conn.execute("ALTER TABLE logins ADD COLUMN user_agent TEXT DEFAULT ''")
            if "password_len" not in login_columns:
                conn.execute("ALTER TABLE logins ADD COLUMN password_len INTEGER DEFAULT 0")
            if "trusted" not in login_columns:
                conn.execute("ALTER TABLE logins ADD COLUMN trusted INTEGER DEFAULT 1")
            if "username_hash" not in login_columns:
                conn.execute("ALTER TABLE logins ADD COLUMN username_hash TEXT DEFAULT ''")

            updated = backfill_username_hash(
                conn,
                normalize_username_hash,
                batch_size=CONFIG.migration_batch_size,
            )
            if updated > 0:
                log_event(
                    LOGGER,
                    20,
                    "db.backfill.username_hash.completed",
                    updated=updated,
                    batch_size=CONFIG.migration_batch_size,
                )

    def log_click(
        self,
        user_id: str,
        ip: str,
        user_agent: str,
        endpoint: str,
        click_x: int,
        click_y: int,
        trusted: bool,
    ) -> None:
        with self.session() as conn:
            conn.execute(
                """
                INSERT INTO clicks(user_id, ip, user_agent, endpoint, click_x, click_y, trusted, time)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, mask_ip(ip), user_agent, endpoint, click_x, click_y, int(trusted), now_iso()),
            )

    def log_login(
        self,
        user_id: str,
        username: str,
        password: str,
        ip: str,
        user_agent: str,
        trusted: bool,
    ) -> None:
        redacted_password, password_len = sanitize_password_for_storage(password)
        username_token = normalize_username_hash(username)
        with self.session() as conn:
            conn.execute(
                """
                INSERT INTO logins(user_id, username, username_hash, password, password_len, ip, user_agent, trusted, time)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    username_token,
                    username_token,
                    redacted_password,
                    password_len,
                    mask_ip(ip),
                    user_agent,
                    int(trusted),
                    now_iso(),
                ),
            )

    def log_admin_access(self, ip: str, success: bool, action: str, detail: str = "") -> None:
        with self.session() as conn:
            conn.execute(
                """
                INSERT INTO admin_access_audit(ip, success, action, detail, time)
                VALUES(?, ?, ?, ?, ?)
                """,
                (mask_ip(ip), int(success), action, detail, now_iso()),
            )

    def get_admin_fail_state(self, ip: str) -> tuple[int, datetime.datetime | None]:
        raw_ip = ip or ""
        with self.session() as conn:
            row = conn.execute(
                "SELECT fail_count, first_fail_time FROM admin_rate_limit WHERE ip = ?",
                (raw_ip,),
            ).fetchone()
        if row is None:
            return 0, None
        return safe_int(str(row["fail_count"]), 0), parse_iso(str(row["first_fail_time"]))

    def set_admin_fail_state(self, ip: str, fail_count: int, first_fail_time: datetime.datetime) -> None:
        raw_ip = ip or ""
        with self.session() as conn:
            conn.execute(
                """
                INSERT INTO admin_rate_limit(ip, fail_count, first_fail_time)
                VALUES(?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    fail_count = excluded.fail_count,
                    first_fail_time = excluded.first_fail_time
                """,
                (raw_ip, fail_count, first_fail_time.isoformat()),
            )

    def clear_admin_fail_state(self, ip: str) -> None:
        raw_ip = ip or ""
        with self.session() as conn:
            conn.execute("DELETE FROM admin_rate_limit WHERE ip = ?", (raw_ip,))

    def purge_old_data(self, retention_days: int) -> dict:
        cutoff = (
            datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=retention_days)
        ).isoformat()
        with self.session() as conn:
            deleted_clicks = conn.execute("DELETE FROM clicks WHERE time < ?", (cutoff,)).rowcount
            deleted_logins = conn.execute("DELETE FROM logins WHERE time < ?", (cutoff,)).rowcount
            deleted_admin = conn.execute("DELETE FROM admin_access_audit WHERE time < ?", (cutoff,)).rowcount
        return {
            "deleted_clicks": deleted_clicks,
            "deleted_logins": deleted_logins,
            "deleted_admin": deleted_admin,
            "cutoff": cutoff,
            "retention_days": retention_days,
        }

    def get_clicks(self) -> list[sqlite3.Row]:
        with self.session() as conn:
            return conn.execute("SELECT * FROM clicks ORDER BY id DESC").fetchall()

    def get_clicks_window(
        self,
        start_dt: datetime.datetime | None,
        end_dt: datetime.datetime | None,
        limit: int | None = None,
    ) -> list[sqlite3.Row]:
        start_iso, end_iso = self._window_iso_bounds(start_dt, end_dt)
        cap = max(1, limit) if limit is not None else None
        with self.session() as conn:
            if start_iso is None or end_iso is None:
                if cap is None:
                    return conn.execute("SELECT * FROM clicks ORDER BY id DESC").fetchall()
                return conn.execute("SELECT * FROM clicks ORDER BY id DESC LIMIT ?", (cap,)).fetchall()

            if cap is None:
                return conn.execute(
                    "SELECT * FROM clicks WHERE time BETWEEN ? AND ? ORDER BY id DESC",
                    (start_iso, end_iso),
                ).fetchall()
            return conn.execute(
                "SELECT * FROM clicks WHERE time BETWEEN ? AND ? ORDER BY id DESC LIMIT ?",
                (start_iso, end_iso, cap),
            ).fetchall()

    def get_logins(self) -> list[sqlite3.Row]:
        with self.session() as conn:
            return conn.execute("SELECT * FROM logins ORDER BY id DESC").fetchall()

    def get_logins_window(
        self,
        start_dt: datetime.datetime | None,
        end_dt: datetime.datetime | None,
        limit: int | None = None,
    ) -> list[sqlite3.Row]:
        start_iso, end_iso = self._window_iso_bounds(start_dt, end_dt)
        cap = max(1, limit) if limit is not None else None
        with self.session() as conn:
            if start_iso is None or end_iso is None:
                if cap is None:
                    return conn.execute("SELECT * FROM logins ORDER BY id DESC").fetchall()
                return conn.execute("SELECT * FROM logins ORDER BY id DESC LIMIT ?", (cap,)).fetchall()

            if cap is None:
                return conn.execute(
                    "SELECT * FROM logins WHERE time BETWEEN ? AND ? ORDER BY id DESC",
                    (start_iso, end_iso),
                ).fetchall()
            return conn.execute(
                "SELECT * FROM logins WHERE time BETWEEN ? AND ? ORDER BY id DESC LIMIT ?",
                (start_iso, end_iso, cap),
            ).fetchall()


# =========================================================
# EMAIL ENGINE
# =========================================================


class EmailEngine:
    def __init__(self, config: Config):
        self.config = config

    def campaign_link(self, user_id: str, scenario: str = "cloud") -> str:
        scenario = normalize_training_scenario(scenario)
        if self.config.ethical_mode:
            return (
                f"http://{self.config.host}:{self.config.port}"
                f"/training-login?id={urllib.parse.quote(user_id)}&scenario={urllib.parse.quote(scenario)}"
            )
        return f"http://{self.config.host}:{self.config.port}/login?id={urllib.parse.quote(user_id)}"

    @staticmethod
    def _smtp_error_kind(exc: Exception) -> str:
        if isinstance(exc, smtplib.SMTPResponseException):
            code = int(exc.smtp_code)
            if 400 <= code < 500:
                return "temporary"
            return "permanent"
        if isinstance(exc, (smtplib.SMTPServerDisconnected, TimeoutError, OSError)):
            return "temporary"
        return "permanent"

    def send_campaign(self, simulate_only: bool = True) -> dict:
        sent = 0
        failures = 0
        for user_id, recipient in TARGET_USERS.items():
            scenario = random.choice(list(TRAINING_SCENARIOS.keys()))
            scenario_label = TRAINING_SCENARIOS[scenario]
            deadline = (datetime.datetime.now() + datetime.timedelta(days=2)).strftime("%d/%m/%Y")
            link = self.campaign_link(user_id, scenario=scenario)
            body = (
                random.choice(PHISHING_TEMPLATES)
                .replace("{link}", link)
                .replace("{scenario}", scenario_label)
                .replace("{deadline}", deadline)
            )

            msg = MIMEText(body)
            msg["Subject"] = random.choice(PHISHING_SUBJECTS).format(scenario=scenario_label, deadline=deadline)
            msg["From"] = self.config.sender_email
            msg["To"] = recipient

            if simulate_only:
                print(f"[SIMULATED EMAIL] to={recipient} subject={msg['Subject']}")
                print(f"[SIMULATED LINK ] {link}")
                log_event(
                    LOGGER,
                    20,
                    "campaign.email.simulated",
                    recipient=recipient,
                    subject=str(msg["Subject"]),
                    scenario=scenario,
                )
                sent += 1
                continue

            try:
                max_attempts = max(1, self.config.smtp_max_retries)
                delivered = False
                for attempt in range(1, max_attempts + 1):
                    if attempt > 1 and self.config.smtp_retry_backoff_seconds > 0:
                        time.sleep(self.config.smtp_retry_backoff_seconds * (attempt - 1))
                    try:
                        with smtplib.SMTP(
                            self.config.smtp_server,
                            self.config.smtp_port,
                            timeout=self.config.smtp_timeout_seconds,
                        ) as smtp:
                            smtp.starttls()
                            smtp.login(self.config.sender_email, self.config.sender_password)
                            smtp.sendmail(self.config.sender_email, recipient, msg.as_string())
                        delivered = True
                        sent += 1
                        log_event(
                            LOGGER,
                            20,
                            "campaign.email.sent",
                            recipient=recipient,
                            scenario=scenario,
                            attempt=attempt,
                        )
                        break
                    except (smtplib.SMTPException, OSError, TimeoutError) as exc:
                        kind = self._smtp_error_kind(exc)
                        is_last = attempt >= max_attempts or kind == "permanent"
                        log_event(
                            LOGGER,
                            40 if is_last else 30,
                            "campaign.email.retry" if not is_last else "campaign.email.error",
                            recipient=recipient,
                            scenario=scenario,
                            attempt=attempt,
                            max_attempts=max_attempts,
                            error_kind=kind,
                            error=str(exc),
                        )
                        if is_last:
                            break
                if not delivered:
                    failures += 1
            except Exception as exc:
                failures += 1
                log_event(LOGGER, 40, "campaign.email.error", recipient=recipient, scenario=scenario, error=str(exc))

        return {"sent": sent, "failures": failures, "simulated": simulate_only}


# =========================================================
# ENGINE WRAPPERS
# =========================================================


class SecurityAnalyzer(BaseSecurityAnalyzer):
    def __init__(self, database: Database):
        super().__init__(
            database=database,
            target_users=TARGET_USERS,
            filter_rows_by_time=filter_rows_by_time,
            parse_training_auth_endpoint=parse_training_auth_endpoint,
            department_for_user=department_for_user,
            safe_int=safe_int,
            parse_iso=parse_iso,
            risk_band=risk_band,
        )


class Reporter(BaseReporter):
    def __init__(self, database: Database, security_analyzer: SecurityAnalyzer):
        super().__init__(
            database=database,
            security_analyzer=security_analyzer,
            now_iso=now_iso,
            normalize_username_hash=normalize_username_hash,
            write_json=write_json,
            write_clicks_csv=write_clicks_csv,
            write_logins_csv=write_logins_csv,
            log_event=log_event,
            logger=LOGGER,
        )


# =========================================================
# GLOBAL SINGLETONS
# =========================================================


def create_app_components(config: Config):
    database = Database(config.database)
    security_analyzer = SecurityAnalyzer(database)
    report_engine = Reporter(database, security_analyzer)
    guard = AdminGuard(database)
    mailer = EmailEngine(config)
    server_cls = create_phishing_server(
        config=config,
        logger=LOGGER,
        log_event=log_event,
        database=database,
        security_analyzer=security_analyzer,
        access_guard=guard,
        training_scenarios=TRAINING_SCENARIOS,
        normalize_training_scenario=normalize_training_scenario,
        normalize_user_id=normalize_user_id,
        safe_int=safe_int,
        clamp=clamp,
        filter_rows_by_time=filter_rows_by_time,
        resolve_dashboard_time_window=resolve_dashboard_time_window,
        parse_training_auth_endpoint=parse_training_auth_endpoint,
        department_for_user=department_for_user,
        normalize_username_hash=normalize_username_hash,
    )
    return database, security_analyzer, report_engine, guard, mailer, server_cls


db, analyzer, reporter, admin_guard, email_engine, PhishingServer = create_app_components(CONFIG)


# =========================================================
# SERVER START
# =========================================================


def start_server() -> None:
    with ThreadingTCPServer((CONFIG.host, CONFIG.port), PhishingServer) as httpd:
        print(f"Server running at http://{CONFIG.host}:{CONFIG.port}")
        print(f"Admin dashboard: http://{CONFIG.host}:{CONFIG.port}/admin")
        print(f"Admin login: http://{CONFIG.host}:{CONFIG.port}/admin-login")
        print(f"Admin logout: http://{CONFIG.host}:{CONFIG.port}/admin-logout")
        log_event(
            LOGGER,
            20,
            "server.started",
            host=CONFIG.host,
            port=CONFIG.port,
            ethical_mode=CONFIG.ethical_mode,
        )
        if CONFIG.cookie_secure:
            print("Secure cookie enabled: use HTTPS in production.")
        if not CONFIG.admin_token:
            print("WARNING: PHISHING_ADMIN_TOKEN not set. Admin login is disabled.")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nServer shutdown requested.")
            log_event(LOGGER, 20, "server.stop.requested", host=CONFIG.host, port=CONFIG.port)
        finally:
            log_event(LOGGER, 20, "server.stopped", host=CONFIG.host, port=CONFIG.port)


# =========================================================
# CLI MENU
# =========================================================


def print_menu() -> None:
    print(
        """
Security Awareness Platform

1 Start local server
2 Send email campaign (simulated)
3 Generate report
4 Security analysis
5 Exit
"""
    )


def main() -> None:
    try:
        validate_runtime_config(CONFIG)
    except ValueError as exc:
        print(f"Invalid configuration: {exc}")
        log_event(LOGGER, 40, "config.invalid", error=str(exc))
        return

    if not CONFIG.admin_token:
        print("PHISHING_ADMIN_TOKEN not set: admin login unavailable.")

    db.init()
    db.migrate_if_needed()
    purge = db.purge_old_data(max(CONFIG.retention_days, 1))
    print(
        f"Retention applied ({purge['retention_days']} days): "
        f"clicks={purge['deleted_clicks']} logins={purge['deleted_logins']} admin={purge['deleted_admin']}"
    )
    log_event(
        LOGGER,
        20,
        "retention.completed",
        days=purge["retention_days"],
        deleted_clicks=purge["deleted_clicks"],
        deleted_logins=purge["deleted_logins"],
        deleted_admin=purge["deleted_admin"],
    )

    while True:
        print_menu()
        try:
            choice = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nInput interrupted. Exiting.")
            break

        if choice == "1":
            start_server()
        elif choice == "2":
            summary = email_engine.send_campaign(simulate_only=True)
            print(
                f"Campaign completed. sent={summary['sent']} failures={summary['failures']} "
                f"simulated={summary['simulated']}"
            )
        elif choice == "3":
            reporter.generate()
        elif choice == "4":
            analyzer.run()
        elif choice == "5":
            print("Exiting.")
            break
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    main()
