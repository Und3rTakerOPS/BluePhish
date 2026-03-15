import os
from dataclasses import dataclass


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def load_dotenv(path: str = ".env") -> None:
    if not os.path.exists(path):
        return

    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            raw = line.strip()
            if not raw or raw.startswith("#") or "=" not in raw:
                continue
            key, value = raw.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value


@dataclass(frozen=True)
class Config:
    host: str = "127.0.0.1"
    port: int = 8080
    database: str = os.getenv("PHISHING_DB_PATH", "awareness.db")
    admin_token: str = os.getenv("PHISHING_ADMIN_TOKEN", "")
    retention_days: int = _env_int("PHISHING_RETENTION_DAYS", 90)
    max_post_body_bytes: int = _env_int("PHISHING_MAX_POST_BODY_BYTES", 16384)
    session_ttl_minutes: int = _env_int("PHISHING_SESSION_TTL_MINUTES", 20)
    cookie_secure: bool = _env_bool("PHISHING_COOKIE_SECURE", False)
    ethical_mode: bool = _env_bool("PHISHING_ETHICAL_MODE", True)
    migration_batch_size: int = _env_int("PHISHING_MIGRATION_BATCH_SIZE", 1000)
    log_file: str = os.getenv("PHISHING_LOG_FILE", "awareness.log")
    log_level: str = os.getenv("PHISHING_LOG_LEVEL", "INFO")

    smtp_server: str = "smtp.gmail.com"
    smtp_port: int = 587
    sender_email: str = "example@example.com"
    sender_password: str = "password"
    smtp_timeout_seconds: int = _env_int("PHISHING_SMTP_TIMEOUT_SECONDS", 10)
    smtp_max_retries: int = _env_int("PHISHING_SMTP_MAX_RETRIES", 3)
    smtp_retry_backoff_seconds: int = _env_int("PHISHING_SMTP_RETRY_BACKOFF_SECONDS", 2)


def validate_runtime_config(config: Config) -> None:
    errors = []

    if not config.host.strip():
        errors.append("CONFIG.host cannot be empty")
    if not config.database.strip():
        errors.append("PHISHING_DB_PATH/CONFIG.database cannot be empty")
    if config.port < 1 or config.port > 65535:
        errors.append("CONFIG.port must be between 1 and 65535")
    if config.retention_days < 1:
        errors.append("PHISHING_RETENTION_DAYS must be >= 1")
    if config.max_post_body_bytes < 1024 or config.max_post_body_bytes > 1_048_576:
        errors.append("PHISHING_MAX_POST_BODY_BYTES must be between 1024 and 1048576")
    if config.session_ttl_minutes < 1 or config.session_ttl_minutes > 1440:
        errors.append("PHISHING_SESSION_TTL_MINUTES must be between 1 and 1440")
    if config.migration_batch_size < 100 or config.migration_batch_size > 50_000:
        errors.append("PHISHING_MIGRATION_BATCH_SIZE must be between 100 and 50000")
    if config.smtp_timeout_seconds < 3 or config.smtp_timeout_seconds > 120:
        errors.append("PHISHING_SMTP_TIMEOUT_SECONDS must be between 3 and 120")
    if config.smtp_max_retries < 1 or config.smtp_max_retries > 5:
        errors.append("PHISHING_SMTP_MAX_RETRIES must be between 1 and 5")
    if config.smtp_retry_backoff_seconds < 0 or config.smtp_retry_backoff_seconds > 10:
        errors.append("PHISHING_SMTP_RETRY_BACKOFF_SECONDS must be between 0 and 10")

    if errors:
        raise ValueError("; ".join(errors))
