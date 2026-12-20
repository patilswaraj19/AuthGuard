"""Configuration settings and security policy constants for AuthGuard."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
DATA_DIR = Path(os.environ.get("AUTHGUARD_DATA_DIR", BASE_DIR / "data"))
LOGS_DIR = Path(os.environ.get("AUTHGUARD_LOGS_DIR", BASE_DIR / "logs"))
DB_PATH = Path(os.environ.get("AUTHGUARD_DB_PATH", DATA_DIR / "authguard.db"))
ALERTS_LOG_PATH = LOGS_DIR / "security_alerts.jsonl"
NOTIFICATIONS_LOG_PATH = LOGS_DIR / "alert_notifications.log"

HOST = os.environ.get("AUTHGUARD_HOST", "127.0.0.1")
PORT = int(os.environ.get("AUTHGUARD_PORT", "8085"))

# Password hashing (OWASP / NIST recommended memory-hard scrypt parameters)
SCRYPT_N = 2**14  # 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 64
SALT_BYTES = 32

# Password policy
MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 128

# Brute-force & account lockout policy
WARN_FAILED_ATTEMPTS = 3
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

# Sliding-window IP rate limiting
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_MAX_AUTH_REQUESTS = 20  # /login, /register, /2fa/verify

# Session & cookie settings
SESSION_COOKIE_NAME = "authguard_session"
CSRF_COOKIE_NAME = "authguard_csrf"
SESSION_TTL_HOURS = 8
SESSION_IDLE_MINUTES = 60
COOKIE_SECURE = os.environ.get("AUTHGUARD_COOKIE_SECURE", "0") == "1"

# Pending 2FA login challenge TTL
MFA_CHALLENGE_TTL_MINUTES = 5

# TOTP (RFC 6238) settings
TOTP_ISSUER = "AuthGuard"
TOTP_PERIOD = 30
TOTP_DIGITS = 6
TOTP_WINDOW = 1  # accept +/- 1 step for minor clock skew

# Demo seed accounts (documented in README; disable via AUTHGUARD_SEED_DEMO=0 in production)
SEED_DEMO_DATA = os.environ.get("AUTHGUARD_SEED_DEMO", "1") == "1"
